package api

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/Eun/filter-go"

	"proxpass/internal/db"
	"proxpass/internal/models"
	"proxpass/internal/proxmox"
	"proxpass/internal/sshhostkey"
)

// isFilterError reports whether err is a client-supplied bad filter (bad JSON,
// unknown field, disallowed operator), which the list handlers answer with a
// 400 rather than a 500.
func isFilterError(err error) bool {
	return errors.Is(err, filter.ErrInvalidFilter)
}

// Admin handlers for the typed /v1 API.
//
// These implement the administrator half of StrictServerInterface on the
// same *SessionHandler as the session endpoints. They are REST resources
// over db.Repository, the typed counterpart of the hand-written
// /admin/rpc endpoint (adminrpc.go): same authority check, same repository,
// a route per resource instead of one tagged-union endpoint.
//
// Authority is decided here, server-side, from the stored identity -- never
// from anything the request carries. Every handler begins by resolving the
// caller and insisting it is the administrator, exactly as the RPC endpoint
// does, so a client credential reaches none of these writes.

// errNotAdminAPI reports a valid credential that is not the administrator.
//
// Distinct from adminrpc.go's errNotAdmin only so the two endpoints stay
// independent; both turn a non-admin caller into a 403.
var errNotAdminAPI = errors.New("this operation requires the administrator")

// The terse body texts the 400/404 responses carry. Named so the same text
// is not repeated across handlers (goconst) and so a reader sees the whole
// vocabulary in one place.
const (
	errMissingBody    = "request body is required"
	errNoSuchInstance = "no such instance"
	errNoSuchClient   = "no such client"
	errNoSuchGroup    = "no such group"
	errNoSuchGuest    = "no such guest"
	errUnknownSubject = "subject kind must be client or group"
)

// gateAdmin is the authorization preamble every admin handler shares.
//
// It resolves the caller and insists it is the administrator, then turns a
// failure into the handler's own typed response: unauth builds the 401 (from
// the terse missing/invalid reason), forbid builds the 403, and a backend
// failure is returned as an error for the strict server to answer 500. ok is
// true only when the caller is the administrator, in which case denied is the
// zero response and the handler proceeds.
//
// The response type R differs per operation, so the two builders are passed
// in as closures; writing it once here is what keeps 33 handlers from each
// repeating the same switch (which dupl rightly rejects). Authority is
// decided here, server-side, from the stored identity -- never from anything
// the request carries.
func gateAdmin[R any](
	ctx context.Context,
	h *SessionHandler,
	unauth func(reason string) R,
	forbid func() R,
) (denied R, ok bool, err error) {
	identity, err := h.callerIdentity(ctx)
	if err != nil {
		switch {
		case errors.Is(err, errNoCredential):
			return unauth(reasonMissingToken), false, nil
		case errors.Is(err, db.ErrNoSuchToken):
			return unauth(reasonInvalidToken), false, nil
		default:
			var zero R
			return zero, false, err
		}
	}
	if !identity.IsAdmin {
		return forbid(), false, nil
	}
	var zero R
	return zero, true, nil
}

// discoverer is what RunDiscovery uses to poll instances.
//
// Optional: NewSessionHandler leaves it nil so the session endpoints, which
// never discover, pull in nothing. RunDiscovery nil-guards it and answers a
// clear error when discovery was not wired, so a deployment that has not
// configured it fails loudly rather than panicking. Wire it with
// WithDiscoverer during server construction.

// WithDiscoverer wires the discoverer RunDiscovery uses and returns h, so it
// can be chained onto NewSessionHandler without changing that signature.
//
// Append-only on purpose: the session API predates discovery and must keep
// constructing with no discoverer, so this is a setter rather than a new
// required argument.
func (h *SessionHandler) WithTermProxyChecker(
	check func(context.Context, *models.ProxmoxInstance) error,
) *SessionHandler {
	h.termProxyChecker = check
	return h
}

func (h *SessionHandler) WithDiscoverer(factory proxmox.DiscovererFactory) *SessionHandler {
	h.discoverer = factory
	return h
}

// --- Instances ---

// ListInstances returns every configured Proxmox instance.
//
//nolint:dupl // parallel REST CRUD across entity types; the symmetry is the point
func (h *SessionHandler) ListInstances(
	ctx context.Context, request ListInstancesRequestObject,
) (ListInstancesResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListInstancesResponseObject {
			return ListInstances401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListInstancesResponseObject {
			return ListInstances403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	instances, err := h.repo.ListProxmoxInstances(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ProxmoxInstance, 0, len(instances))
	for _, inst := range instances {
		out = append(out, toAPIInstance(inst))
	}
	out, err = filter.Match(request.Params.Filter, out, instanceFilterFields)
	if err != nil {
		if isFilterError(err) {
			return ListInstances400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	return ListInstances200JSONResponse(out), nil
}

// AddInstance creates a Proxmox instance and discovers its guests immediately.
func (h *SessionHandler) AddInstance(
	ctx context.Context, request AddInstanceRequestObject,
) (AddInstanceResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) AddInstanceResponseObject {
			return AddInstance401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() AddInstanceResponseObject {
			return AddInstance403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return AddInstance400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	inst := fromAPIInstance(request.Body)

	// For the termproxy console transport, verify the Proxmox VE version
	// supports termproxy with API token auth before storing anything -- the
	// same check `instance add' runs in the CLI (checkTermProxyVersion). Done
	// here, server-side, so the web UI and every other /v1 client get it too:
	// the browser cannot reach the Proxmox node itself. A too-old (or
	// unreachable) node is a 400 with the reason, so the operator sees it
	// immediately rather than when the first console fails to open. The ssh
	// transport needs no such check. The checker is nil in tests and in a
	// deployment that did not wire it, which skips the check.
	if inst.ConsoleTransport == models.ConsoleTransportTermProxy && h.termProxyChecker != nil {
		if err := h.termProxyChecker(ctx, inst); err != nil {
			return AddInstance400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
	}

	if err := h.repo.AddProxmoxInstance(ctx, inst); err != nil {
		if isConflict(err) {
			return AddInstance409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}

	// Discover the new node's guests right away so the guest list is populated
	// without waiting for the next poll. AddProxmoxInstance set inst.ID via
	// RETURNING, which discoverInstance needs to store guests against it. This
	// is best-effort: the node is already stored, so a discovery failure (an
	// unreachable node, a bad token) must not fail the add -- it is logged and
	// the next scheduled pass retries, exactly as the CLI's `instance add'
	// behaves. Skipped when no discoverer is wired (e.g. in tests).
	if h.discoverer != nil {
		if row := h.discoverInstance(ctx, inst); row.Error != nil {
			h.logger.Printf("instance %q added but initial discovery failed: %s",
				inst.Name, *row.Error)
		}
	}

	h.recordAdmin(ctx, EventInstanceAdded, map[string]any{paramName: inst.Name, paramID: inst.ID})
	return AddInstance201JSONResponse(toAPIInstance(inst)), nil
}

// GetInstance returns one instance by id.
//
// There is no GetByID repo method for instances, so the row is found by
// listing and filtering -- the same way ConnectSessionNode's findInstance
// does. A missing row is a 404.
//
//nolint:dupl // parallel REST reads across entity types; the symmetry is the point
func (h *SessionHandler) GetInstance(
	ctx context.Context, request GetInstanceRequestObject,
) (GetInstanceResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetInstanceResponseObject {
			return GetInstance401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetInstanceResponseObject {
			return GetInstance403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	inst, err := h.findInstance(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if inst == nil {
		return GetInstance404JSONResponse{NotFoundJSONResponse{Error: errNoSuchInstance}}, nil
	}
	return GetInstance200JSONResponse(toAPIInstance(inst)), nil
}

// UpdateInstance replaces an instance by id.
func (h *SessionHandler) UpdateInstance(
	ctx context.Context, request UpdateInstanceRequestObject,
) (UpdateInstanceResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) UpdateInstanceResponseObject {
			return UpdateInstance401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() UpdateInstanceResponseObject {
			return UpdateInstance403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return UpdateInstance400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	existing, err := h.findInstance(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return UpdateInstance404JSONResponse{NotFoundJSONResponse{Error: errNoSuchInstance}}, nil
	}
	inst := fromAPIInstance(request.Body)
	inst.ID = request.ID

	// Re-run the termproxy support check on update, exactly as AddInstance does,
	// so an edit that switches an instance TO the termproxy console transport is
	// rejected when the node does not support it -- e.g. a node added over ssh
	// precisely because termproxy was incompatible must not be silently flipped
	// back to termproxy. A too-old or unreachable node is a 400 with the reason,
	// and nothing is stored. The checker is nil in tests / an unwired deployment,
	// which skips the check; the ssh transport is never checked.
	if inst.ConsoleTransport == models.ConsoleTransportTermProxy && h.termProxyChecker != nil {
		if err := h.termProxyChecker(ctx, inst); err != nil {
			return UpdateInstance400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
	}

	if err := h.repo.UpdateProxmoxInstance(ctx, inst); err != nil {
		if isConflict(err) {
			return UpdateInstance409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	h.recordAdmin(ctx, EventInstanceUpdated, map[string]any{paramName: inst.Name, paramID: inst.ID})
	return UpdateInstance200JSONResponse(toAPIInstance(inst)), nil
}

// RemoveInstance deletes an instance by id.
//
//nolint:dupl // parallel REST delete across entity types; the symmetry is the point
func (h *SessionHandler) RemoveInstance(
	ctx context.Context, request RemoveInstanceRequestObject,
) (RemoveInstanceResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RemoveInstanceResponseObject {
			return RemoveInstance401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RemoveInstanceResponseObject {
			return RemoveInstance403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	existing, err := h.findInstance(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return RemoveInstance404JSONResponse{NotFoundJSONResponse{Error: errNoSuchInstance}}, nil
	}
	if err := h.repo.RemoveProxmoxInstance(ctx, request.ID); err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventInstanceRemoved, map[string]any{paramName: existing.Name, paramID: request.ID})
	return RemoveInstance204Response{}, nil
}

// --- Clients ---

// ListClients returns every client, or just the one named by ?name=.
//
// The query form uses GetClientByName, which is the only by-name lookup the
// repository offers; a name that matches nothing is a 404 so a caller can
// tell "no such client" from "a client with no rows".
func (h *SessionHandler) ListClients(
	ctx context.Context, request ListClientsRequestObject,
) (ListClientsResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListClientsResponseObject {
			return ListClients401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListClientsResponseObject {
			return ListClients403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Params.Name != nil {
		client, err := h.repo.GetClientByName(ctx, *request.Params.Name)
		if errors.Is(err, sql.ErrNoRows) {
			return ListClients404JSONResponse{NotFoundJSONResponse{Error: errNoSuchClient}}, nil
		}
		if err != nil {
			return nil, err
		}
		return ListClients200JSONResponse([]AdminClient{toAPIClient(client)}), nil
	}
	clients, err := h.repo.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]AdminClient, 0, len(clients))
	for _, c := range clients {
		out = append(out, toAPIClient(c))
	}
	out, err = filter.Match(request.Params.Filter, out, clientFilterFields)
	if err != nil {
		if isFilterError(err) {
			return ListClients400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	return ListClients200JSONResponse(out), nil
}

// AddClient creates a client.
func (h *SessionHandler) AddClient(
	ctx context.Context, request AddClientRequestObject,
) (AddClientResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) AddClientResponseObject {
			return AddClient401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() AddClientResponseObject {
			return AddClient403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return AddClient400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	client := fromAPIClient(request.Body)
	if err := h.repo.AddClient(ctx, client); err != nil {
		if isConflict(err) {
			return AddClient409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	h.recordAdmin(ctx, EventClientAdded, map[string]any{paramName: client.Name, paramID: client.ID})
	return AddClient201JSONResponse(toAPIClient(client)), nil
}

// GetClient returns one client by id.
//
// There is no GetByID repo method for clients, so the row is found by
// listing and filtering. GetClientByName exists but keys on name, not id.
//
//nolint:dupl // parallel REST reads across entity types; the symmetry is the point
func (h *SessionHandler) GetClient(
	ctx context.Context, request GetClientRequestObject,
) (GetClientResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetClientResponseObject {
			return GetClient401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetClientResponseObject {
			return GetClient403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	client, err := h.findClient(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return GetClient404JSONResponse{NotFoundJSONResponse{Error: errNoSuchClient}}, nil
	}
	return GetClient200JSONResponse(toAPIClient(client)), nil
}

// UpdateClient replaces a client by id.
func (h *SessionHandler) UpdateClient(
	ctx context.Context, request UpdateClientRequestObject,
) (UpdateClientResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) UpdateClientResponseObject {
			return UpdateClient401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() UpdateClientResponseObject {
			return UpdateClient403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return UpdateClient400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	existing, err := h.findClient(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return UpdateClient404JSONResponse{NotFoundJSONResponse{Error: errNoSuchClient}}, nil
	}
	client := fromAPIClient(request.Body)
	client.ID = request.ID
	if err := h.repo.UpdateClient(ctx, client); err != nil {
		if isConflict(err) {
			return UpdateClient409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	h.recordAdmin(ctx, EventClientUpdated, map[string]any{paramName: client.Name, paramID: client.ID})
	return UpdateClient200JSONResponse(toAPIClient(client)), nil
}

// RemoveClient deletes a client by id.
//
//nolint:dupl // parallel REST delete across entity types; the symmetry is the point
func (h *SessionHandler) RemoveClient(
	ctx context.Context, request RemoveClientRequestObject,
) (RemoveClientResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RemoveClientResponseObject {
			return RemoveClient401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RemoveClientResponseObject {
			return RemoveClient403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	existing, err := h.findClient(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return RemoveClient404JSONResponse{NotFoundJSONResponse{Error: errNoSuchClient}}, nil
	}
	if err := h.repo.RemoveClient(ctx, request.ID); err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventClientRemoved, map[string]any{paramName: existing.Name, paramID: request.ID})
	return RemoveClient204Response{}, nil
}

// findClient returns the client with this id, or nil when there is none.
func (h *SessionHandler) findClient(ctx context.Context, id int64) (*models.Client, error) {
	clients, err := h.repo.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range clients {
		if c.ID == id {
			return c, nil
		}
	}
	return nil, nil //nolint:nilnil // "no such client" is the caller's to report
}

// --- Groups ---

// ListGroups returns every group.
//
//nolint:dupl // parallel REST CRUD across entity types; the symmetry is the point
func (h *SessionHandler) ListGroups(
	ctx context.Context, request ListGroupsRequestObject,
) (ListGroupsResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListGroupsResponseObject {
			return ListGroups401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListGroupsResponseObject {
			return ListGroups403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	groups, err := h.repo.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ClientGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, toAPIGroup(g))
	}
	out, err = filter.Match(request.Params.Filter, out, groupFilterFields)
	if err != nil {
		if isFilterError(err) {
			return ListGroups400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	return ListGroups200JSONResponse(out), nil
}

// AddGroup creates a group.
func (h *SessionHandler) AddGroup(
	ctx context.Context, request AddGroupRequestObject,
) (AddGroupResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) AddGroupResponseObject {
			return AddGroup401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() AddGroupResponseObject {
			return AddGroup403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return AddGroup400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	group := fromAPIGroup(request.Body)
	if err := h.repo.AddGroup(ctx, group); err != nil {
		if isConflict(err) {
			return AddGroup409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	h.recordAdmin(ctx, EventGroupAdded, map[string]any{paramName: group.Name, paramID: group.ID})
	return AddGroup201JSONResponse(toAPIGroup(group)), nil
}

// GetGroup returns one group by id.
//
// There is no GetByID repo method for groups, so the row is found by listing
// and filtering.
//
//nolint:dupl // parallel REST reads across entity types; the symmetry is the point
func (h *SessionHandler) GetGroup(
	ctx context.Context, request GetGroupRequestObject,
) (GetGroupResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetGroupResponseObject {
			return GetGroup401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetGroupResponseObject {
			return GetGroup403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	group, err := h.findGroup(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if group == nil {
		return GetGroup404JSONResponse{NotFoundJSONResponse{Error: errNoSuchGroup}}, nil
	}
	return GetGroup200JSONResponse(toAPIGroup(group)), nil
}

// UpdateGroup replaces a group by id.
func (h *SessionHandler) UpdateGroup(
	ctx context.Context, request UpdateGroupRequestObject,
) (UpdateGroupResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) UpdateGroupResponseObject {
			return UpdateGroup401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() UpdateGroupResponseObject {
			return UpdateGroup403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return UpdateGroup400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	existing, err := h.findGroup(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return UpdateGroup404JSONResponse{NotFoundJSONResponse{Error: errNoSuchGroup}}, nil
	}
	group := fromAPIGroup(request.Body)
	group.ID = request.ID
	if err := h.repo.UpdateGroup(ctx, group); err != nil {
		if isConflict(err) {
			return UpdateGroup409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	h.recordAdmin(ctx, EventGroupUpdated, map[string]any{paramName: group.Name, paramID: group.ID})
	return UpdateGroup200JSONResponse(toAPIGroup(group)), nil
}

// RemoveGroup deletes a group by id.
//
//nolint:dupl // parallel REST delete across entity types; the symmetry is the point
func (h *SessionHandler) RemoveGroup(
	ctx context.Context, request RemoveGroupRequestObject,
) (RemoveGroupResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RemoveGroupResponseObject {
			return RemoveGroup401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RemoveGroupResponseObject {
			return RemoveGroup403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	existing, err := h.findGroup(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return RemoveGroup404JSONResponse{NotFoundJSONResponse{Error: errNoSuchGroup}}, nil
	}
	if err := h.repo.RemoveGroup(ctx, request.ID); err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventGroupRemoved, map[string]any{paramName: existing.Name, paramID: request.ID})
	return RemoveGroup204Response{}, nil
}

// findGroup returns the group with this id, or nil when there is none.
func (h *SessionHandler) findGroup(ctx context.Context, id int64) (*models.Group, error) {
	groups, err := h.repo.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g.ID == id {
			return g, nil
		}
	}
	return nil, nil //nolint:nilnil // "no such group" is the caller's to report
}

// --- Guests ---

// ListGuests returns every discovered guest.
//
//nolint:dupl // list endpoints share structure across entity types
func (h *SessionHandler) ListGuests(
	ctx context.Context, request ListGuestsRequestObject,
) (ListGuestsResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListGuestsResponseObject {
			return ListGuests401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListGuestsResponseObject {
			return ListGuests403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	guests, err := h.repo.ListGuests(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]GuestRow, 0, len(guests))
	for _, g := range guests {
		out = append(out, toAPIGuestRow(g))
	}
	out, err = filter.Match(request.Params.Filter, out, guestFilterFields)
	if err != nil {
		if isFilterError(err) {
			return ListGuests400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	return ListGuests200JSONResponse(out), nil
}

// GetGuest returns one guest by id, using the dedicated GetGuestByID lookup.
func (h *SessionHandler) GetGuest(
	ctx context.Context, request GetGuestRequestObject,
) (GetGuestResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetGuestResponseObject {
			return GetGuest401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetGuestResponseObject {
			return GetGuest403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	guest, err := h.repo.GetGuestByID(ctx, request.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return GetGuest404JSONResponse{NotFoundJSONResponse{Error: errNoSuchGuest}}, nil
	}
	if err != nil {
		return nil, err
	}
	return GetGuest200JSONResponse(toAPIGuestRow(guest)), nil
}

// ConfirmGuest clears needs_review on a guest, so its grants take effect.
//
// A guest flagged for review is refused at connect time for everyone,
// administrators included, until an administrator vouches for it here. The
// updated row is returned so the caller sees the flag cleared. A missing row
// is a 404.
func (h *SessionHandler) ConfirmGuest(
	ctx context.Context, request ConfirmGuestRequestObject,
) (ConfirmGuestResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ConfirmGuestResponseObject {
			return ConfirmGuest401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ConfirmGuestResponseObject {
			return ConfirmGuest403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if err := h.repo.ConfirmGuest(ctx, request.ID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ConfirmGuest404JSONResponse{NotFoundJSONResponse{Error: errNoSuchGuest}}, nil
		}
		return nil, err
	}
	guest, err := h.repo.GetGuestByID(ctx, request.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfirmGuest404JSONResponse{NotFoundJSONResponse{Error: errNoSuchGuest}}, nil
	}
	if err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventGuestConfirmed, map[string]any{paramName: guest.Name, paramID: guest.ID})
	return ConfirmGuest200JSONResponse(toAPIGuestRow(guest)), nil
}

// --- Access Rules (guests) ---

// ListAccessRules returns every guest access rule, one row per guest.
//
//nolint:dupl // guest and node access handlers are mirror images
func (h *SessionHandler) ListAccessRules(
	ctx context.Context, request ListAccessRulesRequestObject,
) (ListAccessRulesResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListAccessRulesResponseObject {
			return ListAccessRules401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListAccessRulesResponseObject {
			return ListAccessRules403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	rules, err := h.repo.ListAccessRules(ctx, request.Params.Filter)
	if err != nil {
		if isFilterError(err) {
			return ListAccessRules400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	out := make([]AccessRuleRow, 0, len(rules))
	for _, r := range rules {
		out = append(out, toAPIAccessRuleRow(r))
	}
	return ListAccessRules200JSONResponse(out), nil
}

// GrantAccess grants a client or group access to guests.
//
// The subject's kind selects GrantClientAccess vs GrantGroupAccess; an
// unknown kind is a 400 rather than a silent no-op. The repository takes the
// whole guest-id list at once, so there is no loop here.
func (h *SessionHandler) GrantAccess(
	ctx context.Context, request GrantAccessRequestObject,
) (GrantAccessResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GrantAccessResponseObject {
			return GrantAccess401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GrantAccessResponseObject {
			return GrantAccess403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return GrantAccess400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	subject := request.Body.Subject
	guestIDs := request.Body.GuestIds
	switch subject.Kind {
	case RuleTypeClient:
		if err := h.repo.GrantClientAccess(ctx, subject.ID, guestIDs); err != nil {
			return nil, err
		}
	case RuleTypeGroup:
		if err := h.repo.GrantGroupAccess(ctx, subject.ID, guestIDs); err != nil {
			return nil, err
		}
	default:
		return GrantAccess400JSONResponse{BadRequestJSONResponse{Error: errUnknownSubject}}, nil
	}
	h.recordAdmin(ctx, EventAccessGranted, map[string]any{
		paramSubjectKind: string(subject.Kind), paramSubjectID: subject.ID, "guest_ids": guestIDs,
	})
	return GrantAccess204Response{}, nil
}

// RevokeAccess revokes a client or group's access to guests.
//
// The repository revokes one guest at a time, so this loops over the list;
// as with GrantAccess the subject kind selects client vs group and an
// unknown kind is a 400.
func (h *SessionHandler) RevokeAccess(
	ctx context.Context, request RevokeAccessRequestObject,
) (RevokeAccessResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RevokeAccessResponseObject {
			return RevokeAccess401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RevokeAccessResponseObject {
			return RevokeAccess403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return RevokeAccess400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	subject := request.Body.Subject
	switch subject.Kind {
	case RuleTypeClient:
		for _, gid := range request.Body.GuestIds {
			if err := h.repo.RevokeClientAccess(ctx, subject.ID, gid); err != nil {
				return nil, err
			}
		}
	case RuleTypeGroup:
		for _, gid := range request.Body.GuestIds {
			if err := h.repo.RevokeGroupAccess(ctx, subject.ID, gid); err != nil {
				return nil, err
			}
		}
	default:
		return RevokeAccess400JSONResponse{BadRequestJSONResponse{Error: errUnknownSubject}}, nil
	}
	h.recordAdmin(ctx, EventAccessRevoked, map[string]any{
		paramSubjectKind: string(subject.Kind), paramSubjectID: subject.ID, "guest_ids": request.Body.GuestIds,
	})
	return RevokeAccess204Response{}, nil
}

// --- Instance Access Rules (nodes) ---

// ListInstanceAccessRules returns every node access rule.
//
//nolint:dupl // guest and node access handlers are mirror images
func (h *SessionHandler) ListInstanceAccessRules(
	ctx context.Context, request ListInstanceAccessRulesRequestObject,
) (ListInstanceAccessRulesResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListInstanceAccessRulesResponseObject {
			return ListInstanceAccessRules401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListInstanceAccessRulesResponseObject {
			return ListInstanceAccessRules403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	rules, err := h.repo.ListInstanceAccessRules(ctx, request.Params.Filter)
	if err != nil {
		if isFilterError(err) {
			return ListInstanceAccessRules400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	out := make([]InstanceAccessRuleRow, 0, len(rules))
	for _, r := range rules {
		out = append(out, toAPIInstanceAccessRuleRow(r))
	}
	return ListInstanceAccessRules200JSONResponse(out), nil
}

// GrantInstanceAccess grants a client or group access to Proxmox nodes.
//
// The node counterpart of GrantAccess: subject kind selects client vs group,
// an unknown kind is a 400, and the repository takes the whole instance-id
// list at once.
func (h *SessionHandler) GrantInstanceAccess(
	ctx context.Context, request GrantInstanceAccessRequestObject,
) (GrantInstanceAccessResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GrantInstanceAccessResponseObject {
			return GrantInstanceAccess401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GrantInstanceAccessResponseObject {
			return GrantInstanceAccess403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return GrantInstanceAccess400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	subject := request.Body.Subject
	instanceIDs := request.Body.InstanceIds
	switch subject.Kind {
	case RuleTypeClient:
		if err := h.repo.GrantClientInstanceAccess(ctx, subject.ID, instanceIDs); err != nil {
			return nil, err
		}
	case RuleTypeGroup:
		if err := h.repo.GrantGroupInstanceAccess(ctx, subject.ID, instanceIDs); err != nil {
			return nil, err
		}
	default:
		return GrantInstanceAccess400JSONResponse{BadRequestJSONResponse{Error: errUnknownSubject}}, nil
	}
	h.recordAdmin(ctx, EventInstanceAccessGranted, map[string]any{
		paramSubjectKind: string(subject.Kind), paramSubjectID: subject.ID, "instance_ids": instanceIDs,
	})
	return GrantInstanceAccess204Response{}, nil
}

// RevokeInstanceAccess revokes a client or group's access to nodes.
//
// The repository revokes one instance at a time, so this loops; subject kind
// selects client vs group and an unknown kind is a 400.
func (h *SessionHandler) RevokeInstanceAccess(
	ctx context.Context, request RevokeInstanceAccessRequestObject,
) (RevokeInstanceAccessResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RevokeInstanceAccessResponseObject {
			return RevokeInstanceAccess401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RevokeInstanceAccessResponseObject {
			return RevokeInstanceAccess403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return RevokeInstanceAccess400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	subject := request.Body.Subject
	switch subject.Kind {
	case RuleTypeClient:
		for _, iid := range request.Body.InstanceIds {
			if err := h.repo.RevokeClientInstanceAccess(ctx, subject.ID, iid); err != nil {
				return nil, err
			}
		}
	case RuleTypeGroup:
		for _, iid := range request.Body.InstanceIds {
			if err := h.repo.RevokeGroupInstanceAccess(ctx, subject.ID, iid); err != nil {
				return nil, err
			}
		}
	default:
		return RevokeInstanceAccess400JSONResponse{BadRequestJSONResponse{Error: errUnknownSubject}}, nil
	}
	h.recordAdmin(ctx, EventInstanceAccessRevoked, map[string]any{
		paramSubjectKind: string(subject.Kind), paramSubjectID: subject.ID, "instance_ids": request.Body.InstanceIds,
	})
	return RevokeInstanceAccess204Response{}, nil
}

// --- Default Policy ---

// GetDefaultPolicy returns the fallback access policy.
func (h *SessionHandler) GetDefaultPolicy(
	ctx context.Context, _ GetDefaultPolicyRequestObject,
) (GetDefaultPolicyResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetDefaultPolicyResponseObject {
			return GetDefaultPolicy401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetDefaultPolicyResponseObject {
			return GetDefaultPolicy403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	policy, err := h.repo.GetDefaultPolicy(ctx)
	if err != nil {
		return nil, err
	}
	return GetDefaultPolicy200JSONResponse(toAPIDefaultPolicy(policy)), nil
}

// SetDefaultPolicy replaces the fallback access policy.
func (h *SessionHandler) SetDefaultPolicy(
	ctx context.Context, request SetDefaultPolicyRequestObject,
) (SetDefaultPolicyResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) SetDefaultPolicyResponseObject {
			return SetDefaultPolicy401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() SetDefaultPolicyResponseObject {
			return SetDefaultPolicy403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return SetDefaultPolicy400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	policy := fromAPIDefaultPolicy(request.Body)
	if err := h.repo.SetDefaultPolicy(ctx, policy); err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventPolicySet, map[string]any{
		"client_count": len(policy.AuthorizedClientIDs),
		"group_count":  len(policy.AuthorizedGroupIDs),
	})
	return SetDefaultPolicy200JSONResponse(toAPIDefaultPolicy(policy)), nil
}

// --- Version ---

// GetVersion returns the running proxpass build version. Admin-gated like the
// rest of /v1; the admin UI (already authenticated) fetches it once on load.
func (h *SessionHandler) GetVersion(
	ctx context.Context, _ GetVersionRequestObject,
) (GetVersionResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetVersionResponseObject {
			return GetVersion401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetVersionResponseObject {
			return GetVersion403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	v := h.version
	if v == "" {
		v = devVersion
	}
	return GetVersion200JSONResponse(Version{Version: v}), nil
}

// GetLatestVersion compares the running build against the latest GitHub release.
//
// It is best-effort: when the update check is disabled, the build is "dev", or
// GitHub cannot be reached, it returns the current version with an empty latest
// and update_available=false, so the UI simply shows no hint. The GitHub result
// is cached (see latestResult / latestVersionTTL), so polling it is cheap.
func (h *SessionHandler) GetLatestVersion(
	ctx context.Context, _ GetLatestVersionRequestObject,
) (GetLatestVersionResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetLatestVersionResponseObject {
			return GetLatestVersion401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetLatestVersionResponseObject {
			return GetLatestVersion403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	current := h.version
	if current == "" {
		current = devVersion
	}
	out := LatestVersion{Current: current}
	if h.updateCheck {
		rel := h.latestResult(ctx)
		out.Latest = rel.TagName
		out.HTMLURL = rel.HTMLURL
		out.UpdateAvailable = updateAvailable(current, rel.TagName)
	}
	return GetLatestVersion200JSONResponse(out), nil
}

// GetProxpassSSHPublicKey returns proxpass's SSH public key.
//
// The typed /v1 counterpart of the /admin/rpc GetSSHPublicKey op: it reads the
// same key, but behind gateAdmin it accepts the static REST API token, not
// only an admin session. The admin UI signs in with that token, so this is how
// the "finish SSH setup" dialog shows the exact key to install without the
// operator needing an admin session. The private key never leaves the server,
// and the key file's path on the server is not exposed -- only the public
// authorized_keys line is returned.
func (h *SessionHandler) GetProxpassSSHPublicKey(
	ctx context.Context, _ GetProxpassSSHPublicKeyRequestObject,
) (GetProxpassSSHPublicKeyResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetProxpassSSHPublicKeyResponseObject {
			return GetProxpassSSHPublicKey401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetProxpassSSHPublicKeyResponseObject {
			return GetProxpassSSHPublicKey403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	// The key file's path is deliberately dropped here: the /v1 response
	// exposes only the public key, not where it lives on the server.
	key, _, err := readPublicKey()
	if err != nil {
		return nil, err
	}
	return GetProxpassSSHPublicKey200JSONResponse(SSHPublicKey{Key: key}), nil
}

// --- Settings ---

// ListSettings returns the effective serve configuration, read-only, with
// secrets masked by buildSettings. The stored public endpoint is read from the
// repo (it can change without a restart); everything else comes from the
// snapshot captured at startup.
func (h *SessionHandler) ListSettings(
	ctx context.Context, request ListSettingsRequestObject,
) (ListSettingsResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListSettingsResponseObject {
			return ListSettings401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListSettingsResponseObject {
			return ListSettings403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	// public_endpoint is the one stored setting; a missing row is just an
	// empty value, not an error (the deployment may not have one).
	endpoint, err := h.repo.GetSetting(ctx, db.SettingPublicEndpoint)
	if err != nil {
		endpoint = ""
	}
	snap := h.settings
	if snap == nil {
		snap = &SettingsSnapshot{}
	}
	out, err := filter.Match(request.Params.Filter, buildSettings(snap, endpoint), settingFilterFields)
	if err != nil {
		if isFilterError(err) {
			return ListSettings400JSONResponse{BadRequestJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	return ListSettings200JSONResponse(out), nil
}

// GetSetting returns one setting by key.
//
// An unset key reads back as "" from the repository, which is a legitimate
// value rather than an error, so this answers 200 with an empty value. The
// generated 404 is kept for keys the spec may later restrict, but the
// current store has no notion of "no such key".
func (h *SessionHandler) GetSetting(
	ctx context.Context, request GetSettingRequestObject,
) (GetSettingResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) GetSettingResponseObject {
			return GetSetting401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() GetSettingResponseObject {
			return GetSetting403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	value, err := h.repo.GetSetting(ctx, request.Key)
	if err != nil {
		return nil, err
	}
	return GetSetting200JSONResponse(Setting{Key: request.Key, Value: value}), nil
}

// SetSetting stores a setting value under key.
func (h *SessionHandler) SetSetting(
	ctx context.Context, request SetSettingRequestObject,
) (SetSettingResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) SetSettingResponseObject {
			return SetSetting401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() SetSettingResponseObject {
			return SetSetting403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return SetSetting400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	if err := h.repo.SetSetting(ctx, request.Key, request.Body.Value); err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventSettingChanged, map[string]any{paramKey: request.Key, paramValue: request.Body.Value})
	return SetSetting200JSONResponse(Setting{Key: request.Key, Value: request.Body.Value}), nil
}

// --- Admin Keys ---

// ListAdminKeys returns every administrator public key.
func (h *SessionHandler) ListAdminKeys(
	ctx context.Context, _ ListAdminKeysRequestObject,
) (ListAdminKeysResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ListAdminKeysResponseObject {
			return ListAdminKeys401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ListAdminKeysResponseObject {
			return ListAdminKeys403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	keys, err := h.repo.ListAdminKeys(ctx)
	if err != nil {
		return nil, err
	}
	return ListAdminKeys200JSONResponse(AdminKeyList{PublicKeys: nonNilStrings(keys)}), nil
}

// AddAdminKey adds an administrator public key.
func (h *SessionHandler) AddAdminKey(
	ctx context.Context, request AddAdminKeyRequestObject,
) (AddAdminKeyResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) AddAdminKeyResponseObject {
			return AddAdminKey401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() AddAdminKeyResponseObject {
			return AddAdminKey403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return AddAdminKey400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	if err := h.repo.AddAdminKey(ctx, request.Body.PublicKey); err != nil {
		if isConflict(err) {
			return AddAdminKey409JSONResponse{ConflictJSONResponse{Error: err.Error()}}, nil
		}
		return nil, err
	}
	h.recordAdmin(ctx, EventAdminKeyAdded, map[string]any{paramKey: adminKeySummary(request.Body.PublicKey)})
	return AddAdminKey204Response{}, nil
}

// RemoveAdminKey removes an administrator public key.
func (h *SessionHandler) RemoveAdminKey(
	ctx context.Context, request RemoveAdminKeyRequestObject,
) (RemoveAdminKeyResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RemoveAdminKeyResponseObject {
			return RemoveAdminKey401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RemoveAdminKeyResponseObject {
			return RemoveAdminKey403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return RemoveAdminKey400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}
	// The configured admin key (PROXPASS_ADMIN_KEY) cannot be removed here:
	// serve re-adds it on the next start, so "deleting" it would only lock the
	// configured administrator out until a restart quietly restored it. Refuse
	// with a 409 and a message the UI can show, rather than accept a delete
	// that does not stick.
	if h.protectedAdminKey != "" &&
		strings.TrimSpace(request.Body.PublicKey) == h.protectedAdminKey {
		return RemoveAdminKey409JSONResponse{ConflictJSONResponse{
			Error: "this key is set by PROXPASS_ADMIN_KEY and cannot be removed " +
				"here; change the configuration and restart instead",
		}}, nil
	}
	if err := h.repo.RemoveAdminKey(ctx, request.Body.PublicKey); err != nil {
		return nil, err
	}
	h.recordAdmin(ctx, EventAdminKeyRemoved, map[string]any{paramKey: adminKeySummary(request.Body.PublicKey)})
	return RemoveAdminKey204Response{}, nil
}

// --- Discovery ---

// RunDiscovery polls Proxmox instances for their guests now.
//
// It mirrors the `proxpass discover` CLI command and the background
// discovery loop: for each instance it discovers guests and stores the
// running ones, pruning anything stale, and reports per-instance counts. A
// single instance's failure is recorded in its row and the pass continues,
// so one unreachable node does not fail the whole call.
//
// ?instance=<id> narrows the pass to one instance; an id that matches
// nothing is a 404.
//
// The discoverer is optional (see the field): a deployment that has not
// wired one gets a clear error here rather than a panic. There is no 503 in
// the generated responses, so an unconfigured discoverer surfaces as a 500
// with an explanatory message.
func (h *SessionHandler) RunDiscovery(
	ctx context.Context, request RunDiscoveryRequestObject,
) (RunDiscoveryResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) RunDiscoveryResponseObject {
			return RunDiscovery401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() RunDiscoveryResponseObject {
			return RunDiscovery403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if h.discoverer == nil {
		return nil, errors.New(
			"discovery is not configured on this server: wire a discoverer with WithDiscoverer")
	}

	instances, err := h.repo.ListProxmoxInstances(ctx)
	if err != nil {
		return nil, err
	}
	if request.Params.Instance != nil {
		instances = filterInstancesByID(instances, *request.Params.Instance)
		if len(instances) == 0 {
			return RunDiscovery404JSONResponse{NotFoundJSONResponse{Error: errNoSuchInstance}}, nil
		}
	}

	// Discover instances concurrently so one slow/dead node does not make the
	// request wait out every node's timeout in series: the whole pass is bounded
	// by the slowest single node (requestDiscoveryTimeout), not their sum. Each
	// discoverInstance already bounds and isolates its own node, and StoreGuests
	// is per-instance scoped, so the rows are independent. The slice is indexed
	// (not appended) to keep the response order stable.
	rows := make([]DiscoverInstanceResult, len(instances))
	var wg sync.WaitGroup
	for i, inst := range instances {
		wg.Add(1)
		go func(i int, inst *models.ProxmoxInstance) {
			defer wg.Done()
			rows[i] = h.discoverInstance(ctx, inst)
		}(i, inst)
	}
	wg.Wait()

	result := DiscoverResult{Instances: make([]DiscoverInstanceResult, 0, len(instances))}
	for _, row := range rows {
		result.Total += row.Stored
		result.Instances = append(result.Instances, row)
	}
	h.recordAdmin(ctx, EventDiscoveryRan, map[string]any{
		"instance_count": len(instances), "guests_found": result.Total,
	})
	return RunDiscovery200JSONResponse(result), nil
}

// ScanSSHFingerprints scans an SSH host for its host-key fingerprints so the
// admin UI can offer them when adding a node. It does not store anything and
// opens no session -- it reports what the host currently presents, which the
// operator still has to confirm out of band before pinning.
//
// A host that cannot be reached is a 502 (a bad upstream), not a 500: the
// server is fine, the scanned host is not.
func (h *SessionHandler) ScanSSHFingerprints(
	ctx context.Context, request ScanSSHFingerprintsRequestObject,
) (ScanSSHFingerprintsResponseObject, error) {
	if denied, ok, err := gateAdmin(ctx, h,
		func(reason string) ScanSSHFingerprintsResponseObject {
			return ScanSSHFingerprints401JSONResponse{UnauthorizedJSONResponse{Error: reason}}
		},
		func() ScanSSHFingerprintsResponseObject {
			return ScanSSHFingerprints403JSONResponse{ForbiddenJSONResponse{Error: errNotAdminAPI.Error()}}
		},
	); !ok {
		return denied, err
	}
	if request.Body == nil {
		return ScanSSHFingerprints400JSONResponse{BadRequestJSONResponse{Error: errMissingBody}}, nil
	}

	keys, err := sshhostkey.ScanFingerprints(ctx, request.Body.SSHHost, request.Body.SSHPort)
	if err != nil {
		// The host, not the server, is the problem: surface it as a 502 with
		// the reason so the UI can tell the operator what went wrong.
		return ScanSSHFingerprints502JSONResponse{Error: err.Error()}, nil
	}

	out := make([]SSHFingerprint, 0, len(keys))
	for _, k := range keys {
		out = append(out, SSHFingerprint{KeyType: k.KeyType, Fingerprint: k.Fingerprint})
	}
	return ScanSSHFingerprints200JSONResponse(out), nil
}

// requestDiscoveryTimeout bounds a single instance's discovery when it runs
// INSIDE a request (AddInstance, RunDiscovery). The REST client's own timeout is
// a 15s backstop meant for the background loop; an interactive request must
// answer faster than that, so a node that accepts the connection but never
// responds returns a prompt "unreachable" instead of making the UI appear to
// hang. Shorter than the client timeout on purpose.
const requestDiscoveryTimeout = 8 * time.Second

// discoverInstance runs one instance's discovery pass and reports its counts.
//
// A discovery or store failure is recorded on the row's Error and the pass
// moves on, exactly as the CLI and background loop do: one bad instance must
// not fail the others. The network call is bounded by a per-instance deadline
// so one slow/dead node cannot stall the request past requestDiscoveryTimeout.
func (h *SessionHandler) discoverInstance(
	ctx context.Context, inst *models.ProxmoxInstance,
) DiscoverInstanceResult {
	row := DiscoverInstanceResult{InstanceID: inst.ID, Name: inst.Name}

	ctx, cancel := context.WithTimeout(ctx, requestDiscoveryTimeout)
	defer cancel()

	guests, err := h.discoverer(inst).DiscoverGuests(ctx)
	if err != nil {
		msg := err.Error()
		row.Error = &msg
		return row
	}
	row.Discovered = len(guests)

	stored, removed, err := proxmox.StoreGuests(ctx, h.repo, inst, guests, h.guestRetention)
	if err != nil {
		msg := err.Error()
		row.Error = &msg
		return row
	}
	row.Stored = stored
	row.Removed = removed
	return row
}

// filterInstancesByID returns the instance with id, or an empty slice.
func filterInstancesByID(
	instances []*models.ProxmoxInstance, id int64,
) []*models.ProxmoxInstance {
	for _, inst := range instances {
		if inst.ID == id {
			return []*models.ProxmoxInstance{inst}
		}
	}
	return nil
}
