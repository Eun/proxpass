package db

import (
	"context"
	"errors"
	"time"

	"proxpass/internal/models"
)

// SeenGuest is what one discovery pass reported about a guest, as much as
// ReconcileGuests needs to decide whether a row's guest is gone.
type SeenGuest struct {
	ProxmoxID   int
	Running     bool
	Fingerprint string
}

type Repository interface {
	// Lifecycle
	Close() error

	// Proxmox Instances
	AddProxmoxInstance(ctx context.Context, inst *models.ProxmoxInstance) error
	ListProxmoxInstances(ctx context.Context) ([]*models.ProxmoxInstance, error)
	UpdateProxmoxInstance(ctx context.Context, inst *models.ProxmoxInstance) error
	RemoveProxmoxInstance(ctx context.Context, id int64) error

	// Guests
	// UpsertGuest stores a guest, matching on (proxmox_id, instance_id)
	// among the rows that still hold the vmid, then on identity: a guest
	// whose IdentityFingerprint differs from the stored one is a DIFFERENT
	// guest that re-used the vmid, so the old row is marked superseded (its
	// grants stay with it) and a new row with no grants is inserted.
	UpsertGuest(ctx context.Context, guest *models.Guest) error
	// UpsertDiscoveredGuest is UpsertGuest for a guest discovery read from
	// Proxmox. It differs in one way: a brand-new row with no identity
	// fingerprint is marked NeedsReview and has no access until confirmed.
	UpsertDiscoveredGuest(ctx context.Context, guest *models.Guest) error
	ListGuests(ctx context.Context) ([]*models.Guest, error)
	GetGuestByID(ctx context.Context, id int64) (*models.Guest, error)
	// ConfirmGuest clears NeedsReview. sql.ErrNoRows when there is no such guest.
	ConfirmGuest(ctx context.Context, id int64) error
	// RebindGuestAccess moves the access rules of guest row from onto guest
	// row to, dropping any that to already has. It is how an administrator
	// carries the grants of a superseded guest over to the guest that took
	// its vmid; nothing does it automatically.
	RebindGuestAccess(ctx context.Context, from, to int64) error
	// ReconcileGuests applies a discovery pass to the instance's guests that
	// it did not just upsert as running: they are marked missing (once,
	// keeping their access rules, so downtime costs no grants) and are
	// deleted together with their rules only when they are gone for good --
	// absent, superseded, or reported with a different identity -- and have
	// been missing longer than retention. A guest merely stopped on the host
	// is not gone. retention 0 deletes every non-running guest at once, the
	// behavior before grants were kept. Returns how many rows were deleted.
	ReconcileGuests(
		ctx context.Context, instanceID int64, seen []SeenGuest, retention time.Duration, now time.Time,
	) (int, error)

	// Clients
	AddClient(ctx context.Context, client *models.Client) error
	ListClients(ctx context.Context) ([]*models.Client, error)
	UpdateClient(ctx context.Context, client *models.Client) error
	RemoveClient(ctx context.Context, id int64) error
	GetClientByName(ctx context.Context, name string) (*models.Client, error)

	// Groups
	AddGroup(ctx context.Context, group *models.Group) error
	ListGroups(ctx context.Context) ([]*models.Group, error)
	UpdateGroup(ctx context.Context, group *models.Group) error
	RemoveGroup(ctx context.Context, id int64) error

	// Access Rules
	ListAccessRules(ctx context.Context, filter *string) ([]*models.AccessRuleRow, error)
	GrantClientAccess(ctx context.Context, clientID int64, guestIDs []int64) error
	GrantGroupAccess(ctx context.Context, groupID int64, guestIDs []int64) error
	RevokeClientAccess(ctx context.Context, clientID, guestID int64) error
	RevokeGroupAccess(ctx context.Context, groupID, guestID int64) error

	// Instance Access Rules
	//
	// The same four operations against Proxmox nodes rather than guests.
	// Separate methods rather than a target-kind argument: the two have
	// different tables and different consequences, and a caller that has
	// to pass a discriminator can pass the wrong one.
	ListInstanceAccessRules(ctx context.Context, filter *string) ([]*models.InstanceAccessRuleRow, error)
	GrantClientInstanceAccess(ctx context.Context, clientID int64, instanceIDs []int64) error
	GrantGroupInstanceAccess(ctx context.Context, groupID int64, instanceIDs []int64) error
	RevokeClientInstanceAccess(ctx context.Context, clientID, instanceID int64) error
	RevokeGroupInstanceAccess(ctx context.Context, groupID, instanceID int64) error

	// Default Policy
	SetDefaultPolicy(ctx context.Context, policy *models.DefaultAccessPolicy) error
	GetDefaultPolicy(ctx context.Context) (*models.DefaultAccessPolicy, error)

	// Settings
	SetSetting(ctx context.Context, key, value string) error
	GetSetting(ctx context.Context, key string) (string, error)

	// Admin Keys
	AddAdminKey(ctx context.Context, pubKey string) error
	ListAdminKeys(ctx context.Context) ([]string, error)
	RemoveAdminKey(ctx context.Context, pubKey string) error

	// Session Tokens
	//
	// The bearer tokens a session presents to the API instead of opening
	// this database itself. Minted by `proxpass authorized-keys', redeemed
	// by `proxpass serve'. Two processes, so the handoff has to be stored
	// rather than kept in memory.
	MintSessionToken(ctx context.Context, tokenHash string, identity *models.SessionIdentity, now, expiresAt time.Time) error
	// RedeemSessionToken atomically consumes a token and returns whoever it
	// was issued for, or ErrNoSuchToken when it is unknown, expired or has
	// already been used. Single use is the point: see the method comment.
	RedeemSessionToken(ctx context.Context, tokenHash string, now time.Time) (*models.SessionIdentity, error)

	// API Sessions
	//
	// What a session holds after exchanging its one-shot environment token.
	// Unlike the above, LookupAPISession does NOT consume: a session asks
	// repeatedly over its lifetime.
	CreateAPISession(ctx context.Context, tokenHash string, identity *models.SessionIdentity, now, expiresAt time.Time) error
	LookupAPISession(ctx context.Context, tokenHash string, now time.Time) (*models.SessionIdentity, error)
	RevokeAPISession(ctx context.Context, tokenHash string) error

	// Activity Log
	//
	// The audit trail of state-changing admin mutations and session
	// logins/console/sftp/commands. AddActivityEvent appends one row;
	// ListActivity returns a newest-first page; CountActivity backs
	// limit/offset pagination; DeleteActivityOlderThan enforces retention
	// and returns how many rows it removed.
	AddActivityEvent(ctx context.Context, event *models.ActivityEvent) error
	ListActivity(ctx context.Context, limit, offset int, filter *string) ([]*models.ActivityEvent, error)
	CountActivity(ctx context.Context, filter *string) (int, error)
	DeleteActivityOlderThan(ctx context.Context, cutoff time.Time) (int, error)

	// Access check (used by the proxy)
	HasAccess(ctx context.Context, clientID, guestID int64) (bool, error)

	// HasInstanceAccess reports whether a client may reach a Proxmox node
	// itself. Unlike HasAccess it does NOT consult the default policy: see
	// the implementation for why.
	HasInstanceAccess(ctx context.Context, clientID, instanceID int64) (bool, error)
}

// ErrNoSuchToken reports a bearer token that cannot be redeemed.
//
// Deliberately one error for "never existed", "expired" and "already used":
// the caller turns all three into the same 401, and distinguishing them in
// the API would tell an attacker which guesses were once valid.
var ErrNoSuchToken = errors.New("no such session token")

// Setting keys.
//
// These name configuration that `proxpass serve' persists so that a session
// can read it: sshd gives the session a fresh environment, so anything passed
// as PROXPASS_* reaches serve and nowhere else.
const (
	// SettingPublicEndpoint is the hostname clients use to reach this
	// proxpass, shown in the guest console's status bar. Empty when the
	// deployment has not been told what it is.
	SettingPublicEndpoint = "public_endpoint"

	// SettingGuestRetention is the --guest-retention value `proxpass serve'
	// runs with, as a Go duration string. The admin CLI runs in a session,
	// which cannot see serve's environment, so it reads the value from here
	// to use the same retention as the background discovery loop.
	SettingGuestRetention = "guest_retention"
)
