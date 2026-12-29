package proxmox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"proxpass/internal/models"
)

// APIClient communicates with the Proxmox VE REST API.
type APIClient struct {
	baseURL     string
	tokenID     string
	tokenSecret string
	httpClient  *http.Client
	sshHost     string // used to identify this node among the cluster nodes
}

// NewAPIClient creates an API client for the given Proxmox instance.
// Returns an error if inst.APIURL is missing a scheme (e.g. "pve:8006"
// instead of "https://pve:8006"), which would cause url.Parse to treat
// the hostname as a scheme and silently drop the port.
func NewAPIClient(inst *models.ProxmoxInstance) (*APIClient, error) {
	parsed, err := url.Parse(strings.TrimRight(inst.APIURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid api-url %q: %w", inst.APIURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("invalid api-url %q: must start with http:// or https://", inst.APIURL)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("invalid api-url %q: missing host", inst.APIURL)
	}
	return &APIClient{
		// Use the trimmed original string, not parsed.String(), to guarantee
		// the port is preserved exactly as the user specified it.
		baseURL:     strings.TrimRight(inst.APIURL, "/"),
		tokenID:     inst.APITokenID,
		tokenSecret: inst.APITokenSecret,
		sshHost:     inst.SSHHost,
		httpClient:  newHTTPClient(inst.InsecureTLS),
	}, nil
}

// clientTimeout bounds every REST call (and the termproxy ticket POST) end to
// end. Without it a black-holed node -- one that accepts no connection and sends
// no RST -- hangs the caller until the OS TCP stack gives up (minutes). That is
// what made a single down node take out the whole appliance: discovery and the
// admin add/discover handlers ran this client with no deadline of their own, so
// the hung request pinned the handler and the discovery pass indefinitely. A
// generous but finite cap turns "forever" into a bounded failure the callers
// already handle (they log the error and move on).
const clientTimeout = 15 * time.Second

// dialTimeout bounds just the TCP connect, so an unreachable host fails fast
// rather than waiting out the full clientTimeout on connection setup alone.
const dialTimeout = 5 * time.Second

// The two shared transports -- one verifying TLS, one not. They are built ONCE
// and reused by every client, because a *http.Transport owns the connection
// pool: a fresh one per call (which is what NewAPIClient used to do on every
// discovery pass, per instance) leaks an idle keep-alive connection and its
// reader goroutine every pass, forever, since nothing closes it. Over hours that
// fd/goroutine/memory creep is what made the appliance go unresponsive even
// though no single handler was slow. Two transports (not one) because the TLS
// config differs by the instance's insecure flag, and a Transport's TLSClientConfig
// must not be mutated after use. Both set connection-pool bounds so idle
// connections cannot accumulate without limit.
var (
	sharedTransportVerify   = newTransport(false)
	sharedTransportInsecure = newTransport(true)
)

// newTransport builds one shared *http.Transport. Callers reuse the two package
// instances above rather than allocating per request.
func newTransport(insecure bool) *http.Transport {
	var tlsConfig *tls.Config
	if insecure {
		tlsConfig = &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // opt-in per instance via --insecure; Proxmox often uses self-signed certs
		}
	}
	return &http.Transport{
		TLSClientConfig: tlsConfig,
		// Bound the TCP connect separately so an unreachable host fails in
		// seconds rather than waiting out the whole clientTimeout.
		DialContext: (&net.Dialer{Timeout: dialTimeout}).DialContext,
		// Bound the idle-connection pool so it cannot grow without limit and so a
		// connection to a node that has gone away is eventually reaped rather than
		// held open forever.
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
	}
}

// newHTTPClient builds the *http.Client used for every REST call and the
// termproxy ticket POST. It reuses one of the two shared transports (verifying
// or insecure) rather than allocating a new one, so repeated calls -- every
// discovery pass builds a client per instance -- do not leak connection pools.
// TLS certificate verification is ON unless insecure is set.
func newHTTPClient(insecure bool) *http.Client {
	transport := sharedTransportVerify
	if insecure {
		transport = sharedTransportInsecure
	}
	return &http.Client{
		// A finite overall timeout so an unreachable or black-holed node can
		// never hang a request forever. The per-call context can still cut it
		// shorter; this is the backstop for callers that pass a context with no
		// deadline (e.g. the discovery loop on the root context).
		Timeout: clientTimeout,
		// Never follow redirects. Proxmox can redirect to a URL that drops the
		// port (e.g. https://host:8006 → https://host), which would silently
		// connect to port 443 instead.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: transport,
	}
}

// DiscoverGuests fetches LXC containers and QEMU VMs from the single cluster
// node that matches inst.SSHHost. The node name is resolved via the Proxmox
// REST API itself (no SSH required): /api2/json/nodes returns all node names,
// and we match SSHHost against them by exact match or FQDN prefix.
func (c *APIClient) DiscoverGuests(ctx context.Context) ([]*models.Guest, error) {
	node, err := c.resolveNodeName(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve node name: %w", err)
	}

	cts, err := c.getNodeGuests(ctx, node, "lxc", models.GuestTypeCT)
	if err != nil {
		return nil, fmt.Errorf("get lxc on node %s: %w", node, err)
	}

	vms, err := c.getNodeGuests(ctx, node, "qemu", models.GuestTypeVM)
	if err != nil {
		return nil, fmt.Errorf("get qemu on node %s: %w", node, err)
	}

	return append(cts, vms...), nil
}

// ResolveNodeName returns the Proxmox node name for this instance.
//
// When sshHost is non-empty, it is matched against the cluster node list
// (case-insensitive exact match, or FQDN-prefix: "rome.domain" → "rome").
//
// When sshHost is empty, OR when it matches no node in the cluster, the local
// node is identified via GET /api2/json/cluster/status, which marks the node
// serving the request with local=1. This is the right answer whenever
// --api-url already points at the target node: the node that answers the API
// request is the node we want, regardless of what name was used to reach it.
//
// The fallback matters because an ssh-host need not look anything like a node
// name -- it is frequently a bare IP address (e.g. "10.0.0.5"), which can
// never equal or prefix a short node name like "pve-ravioli". Rather than
// fail, we let the API tell us which node --api-url landed on.
func (c *APIClient) ResolveNodeName(ctx context.Context, sshHost string) (string, error) {
	if sshHost == "" {
		// No ssh-host hint: ask the API which node is local (serves this request).
		return c.getLocalNode(ctx)
	}

	nodes, err := c.getNodes(ctx)
	if err != nil {
		return "", err
	}

	ssh := strings.ToLower(sshHost)
	for _, node := range nodes {
		n := strings.ToLower(node)
		if ssh == n || strings.HasPrefix(ssh, n+".") {
			return node, nil
		}
	}

	// ssh-host matched no node name. Fall back to the node that served this
	// API request (--api-url points at exactly one node), instead of failing:
	// an IP address or any alias that does not resemble the node name is a
	// perfectly valid way to reach a node.
	return c.getLocalNode(ctx)
}

// getLocalNode calls GET /api2/json/cluster/status and returns the node name
// whose "local" field is 1 — that is, the node serving this API request.
// This is how we determine which node --api-url points at without requiring
// the user to supply --ssh-host in termproxy mode.
func (c *APIClient) getLocalNode(ctx context.Context) (string, error) {
	body, err := c.doGet(ctx, "/api2/json/cluster/status")
	if err != nil {
		return "", fmt.Errorf("get cluster status: %w", err)
	}

	var resp clusterStatusResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("decode cluster status: %w", err)
	}

	for _, entry := range resp.Data {
		if entry.Type == "node" && entry.Local == 1 {
			return entry.Name, nil
		}
	}
	return "", fmt.Errorf("no local node found in cluster status response")
}

// resolveNodeName is the internal wrapper used by DiscoverGuests.
// It resolves c.sshHost against the cluster node list.
func (c *APIClient) resolveNodeName(ctx context.Context) (string, error) {
	return c.ResolveNodeName(ctx, c.sshHost)
}

// --- Proxmox API response structures ---

type nodesResponse struct {
	Data []nodeEntry `json:"data"`
}

type nodeEntry struct {
	Node   string `json:"node"`
	Status string `json:"status"`
}

type clusterStatusResponse struct {
	Data []clusterStatusEntry `json:"data"`
}

type clusterStatusEntry struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Local int    `json:"local"` // 1 when this entry is the local node
}

type guestsResponse struct {
	Data []guestEntry `json:"data"`
}

type guestEntry struct {
	VMID   int    `json:"vmid"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// guestConfigResponse is the subset of GET /nodes/{node}/{lxc|qemu}/{vmid}/config
// we read. Proxmox reports unprivileged as the integer 1 for an unprivileged
// container and OMITS the key (or reports 0) for a privileged one, so a plain
// int whose zero value is 0 maps a missing key to privileged -- the safe
// default. See models.Guest.Unprivileged.
//
// Meta and SMBIOS1 feed the identity fingerprint, see guestIdentity. Digest
// is deliberately NOT read: it changes with every config edit, so using it
// would make a rename or a memory change look like a different guest.
type guestConfigResponse struct {
	Data struct {
		Unprivileged int    `json:"unprivileged"`
		Meta         string `json:"meta"`
		SMBIOS1      string `json:"smbios1"`
	} `json:"data"`
}

// parseKV splits a Proxmox property string ("a=1,b=2") into its pairs. Items
// without an equals sign are skipped.
func parseKV(s string) map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		if ok && k != "" && v != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// guestIdentity builds the identity fingerprint of a guest from its config,
// or "" when the config records none.
//
// A vmid is reused when a guest is destroyed and another created, so grants
// must follow the guest, not the number. The creation-time fields of the
// "meta" property are stable for the life of a guest and change when it is
// re-created: uid if present, else ctime. A QEMU guest without meta falls
// back to the smbios1 uuid. The config digest and the name are never used:
// the digest changes on every edit and a rename must keep the guest's grants.
//
// Not verified against a real Proxmox node: the field names follow the
// Proxmox config schema; see doc/architecture.md.
func guestIdentity(guestType models.GuestType, meta, smbios1 string) string {
	m := parseKV(meta)
	if uid := m["uid"]; uid != "" {
		return "uid:" + uid
	}
	if ctime := m["ctime"]; ctime != "" {
		return "ctime:" + ctime
	}
	if guestType == models.GuestTypeVM {
		if uuid := parseKV(smbios1)["uuid"]; uuid != "" {
			return "smbios:" + uuid
		}
	}
	return ""
}

// --- internal helpers ---

// doGet performs an authenticated GET and returns the response body.
func (c *APIClient) doGet(ctx context.Context, path string) ([]byte, error) {
	reqURL := c.baseURL + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("new request %s: %w", reqURL, err)
	}
	req.Header.Set("Authorization",
		fmt.Sprintf("PVEAPIToken=%s=%s", c.tokenID, c.tokenSecret))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", reqURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body %s: %w", reqURL, err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d: %s", reqURL, resp.StatusCode, string(body))
	}

	return body, nil
}

// getNodes returns the list of node names from the cluster.
func (c *APIClient) getNodes(ctx context.Context) ([]string, error) {
	body, err := c.doGet(ctx, "/api2/json/nodes")
	if err != nil {
		return nil, err
	}

	var resp nodesResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode nodes response: %w", err)
	}

	names := make([]string, 0, len(resp.Data))
	for _, n := range resp.Data {
		names = append(names, n.Node)
	}
	return names, nil
}

// getNodeGuests fetches guests of a given kind ("lxc" or "qemu") from a node.
func (c *APIClient) getNodeGuests(ctx context.Context, node, kind string, guestType models.GuestType) ([]*models.Guest, error) {
	path := fmt.Sprintf("/api2/json/nodes/%s/%s", node, kind)
	body, err := c.doGet(ctx, path)
	if err != nil {
		return nil, err
	}

	var resp guestsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode %s response for node %s: %w", kind, node, err)
	}

	guests := make([]*models.Guest, 0, len(resp.Data))
	for _, entry := range resp.Data {
		g := &models.Guest{
			Type:      guestType,
			ProxmoxID: entry.VMID,
			Name:      entry.Name,
			Status:    normalizeStatus(entry.Status),
		}
		// The config gives the identity fingerprint and, for a container,
		// whether it is unprivileged. Privilege is a container concept: a
		// VM has no user namespace. Reading it is what lets a command
		// entering a PRIVILEGED container skip nsenter -U, which would
		// otherwise fail with EINVAL. A fetch error for a container fails
		// the pass; for a VM the config was never needed before, so an
		// error there only leaves the fingerprint empty (adopt, never
		// supersede) rather than making discovery fail.
		cfg, err := c.getGuestConfig(ctx, node, kind, entry.VMID)
		switch {
		case err == nil:
			g.Unprivileged = guestType == models.GuestTypeCT && cfg.Data.Unprivileged == 1
			g.IdentityFingerprint = guestIdentity(guestType, cfg.Data.Meta, cfg.Data.SMBIOS1)
		case guestType == models.GuestTypeCT:
			return nil, fmt.Errorf("get lxc %d config on node %s: %w", entry.VMID, node, err)
		}
		guests = append(guests, g)
	}
	return guests, nil
}

// getGuestConfig reads GET /nodes/{node}/{kind}/{vmid}/config.
func (c *APIClient) getGuestConfig(ctx context.Context, node, kind string, vmid int) (*guestConfigResponse, error) {
	path := fmt.Sprintf("/api2/json/nodes/%s/%s/%d/config", node, kind, vmid)
	body, err := c.doGet(ctx, path)
	if err != nil {
		return nil, err
	}
	var resp guestConfigResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode %s config response: %w", kind, err)
	}
	return &resp, nil
}

// Compile-time check: *APIClient must satisfy GuestDiscoverer.
var _ GuestDiscoverer = (*APIClient)(nil)

// DefaultDiscovererFactory creates an APIClient-based discoverer.
// If the instance URL is invalid it returns a discoverer that immediately
// returns an error, so the error surfaces at discovery time rather than panicking.
func DefaultDiscovererFactory(inst *models.ProxmoxInstance) GuestDiscoverer {
	client, err := NewAPIClient(inst)
	if err != nil {
		return &errDiscoverer{err: err}
	}
	return client
}

// errDiscoverer is a GuestDiscoverer that always returns a fixed error.
type errDiscoverer struct{ err error }

func (e *errDiscoverer) DiscoverGuests(_ context.Context) ([]*models.Guest, error) {
	return nil, e.err
}

// normalizeStatus maps a raw status string to one of the known Status
// constants. Unknown values default to StatusStopped.
func normalizeStatus(raw string) models.Status {
	switch strings.ToLower(raw) {
	case "running":
		return models.StatusRunning
	case "stopped":
		return models.StatusStopped
	default:
		return models.StatusStopped
	}
}

// minTermProxyVersion is the minimum pve-manager version that supports
// termproxy with API token auth end-to-end.
//
// History:
//   - pve-manager 9.0.13 (2025-11-14): REST endpoint allows API tokens for
//     POST .../termproxy and GET .../vncwebsocket.
//   - pve-container 6.1.3 + pve-manager 9.1.9 (both 2026-04-21): pass
//     --vncticket-endpoint to the termproxy binary, which makes it validate
//     via the vncticket endpoint instead of /access/ticket (which rejects
//     API token IDs as invalid usernames).
//
// Therefore the minimum working version is pve-manager 9.1.9.
var minTermProxyVersion = [3]int{9, 1, 9}

// versionResponse is the JSON envelope from GET /api2/json/version.
type versionResponse struct {
	Data struct {
		Version string `json:"version"` // full pve-manager version, e.g. "9.1.9"
		Release string `json:"release"` // major.minor, e.g. "9.1"
	} `json:"data"`
}

// CheckTermProxySupport calls GET /api2/json/version and returns an error if
// the pve-manager version is older than minTermProxyVersion.
func (c *APIClient) CheckTermProxySupport(ctx context.Context) error {
	body, err := c.doGet(ctx, "/api2/json/version")
	if err != nil {
		return fmt.Errorf("get proxmox version: %w", err)
	}

	var resp versionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("decode version response: %w", err)
	}

	version := resp.Data.Version
	if version == "" {
		return fmt.Errorf("proxmox version response missing 'version' field")
	}

	got, err := parsePVEVersion(version)
	if err != nil {
		return fmt.Errorf("parse proxmox version %q: %w", version, err)
	}

	required := minTermProxyVersion
	if got[0] < required[0] ||
		(got[0] == required[0] && got[1] < required[1]) ||
		(got[0] == required[0] && got[1] == required[1] && got[2] < required[2]) {
		return fmt.Errorf(
			"proxmox VE %s does not support the termproxy console transport: "+
				"requires pve-manager >= %d.%d.%d "+
				"(pve-container 6.1.3 + pve-manager 9.1.9, released 2026-04-21); "+
				"use --console-transport ssh instead, or upgrade your proxmox host",
			version, required[0], required[1], required[2],
		)
	}
	return nil
}

// APIConnectionStatus classifies the result of probing the Proxmox REST API.
type APIConnectionStatus int

const (
	// APIConnectionOK means the HTTPS handshake completed, the token was
	// accepted and the API answered: TLS is working end to end.
	APIConnectionOK APIConnectionStatus = iota
	// APIConnectionCertError means the TLS certificate was rejected. The host
	// serves a certificate this proxpass does not trust; add the instance with
	// --insecure-tls or give the host a trusted certificate.
	APIConnectionCertError
	// APIConnectionUnreachable means the host could not be reached at all
	// (connection refused, no route, timeout, DNS failure).
	APIConnectionUnreachable
	// APIConnectionAuthError means the host answered but rejected the API token
	// (HTTP 401). TLS is working; the credentials are wrong.
	APIConnectionAuthError
	// APIConnectionError is any other failure (e.g. an unexpected status or a
	// malformed response).
	APIConnectionError
)

// APIConnectionResult is the outcome of CheckAPIConnection.
type APIConnectionResult struct {
	Status APIConnectionStatus
	// Err is the underlying error for a non-OK status, suitable for printing.
	Err error
}

// OK reports whether the API connection (including TLS verification) works.
func (r APIConnectionResult) OK() bool { return r.Status == APIConnectionOK }

// CheckAPIConnection probes the Proxmox REST API with a single authenticated
// GET /api2/json/version and classifies the outcome, so a caller can tell
// "TLS working" from a certificate rejection, an unreachable host, or a
// rejected token. TLS verification is governed by the instance's InsecureTLS
// setting, exactly as every other call on this client.
func (c *APIClient) CheckAPIConnection(ctx context.Context) APIConnectionResult {
	_, err := c.doGet(ctx, "/api2/json/version")
	if err == nil {
		return APIConnectionResult{Status: APIConnectionOK}
	}

	// A rejected certificate: the handshake failed verification.
	var certErr *tls.CertificateVerificationError
	var unknownAuthErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuthErr) || errors.As(err, &hostnameErr) {
		return APIConnectionResult{Status: APIConnectionCertError, Err: err}
	}

	// The token was rejected: the host answered, so TLS itself is fine.
	// doGet reports this as a plain status error, not a typed one.
	if strings.Contains(err.Error(), "status 401") {
		return APIConnectionResult{Status: APIConnectionAuthError, Err: err}
	}

	// A transport-level failure with no certificate error is an unreachable
	// host (refused, timed out, no route, DNS).
	var netErr net.Error
	var opErr *net.OpError
	if errors.As(err, &netErr) || errors.As(err, &opErr) {
		return APIConnectionResult{Status: APIConnectionUnreachable, Err: err}
	}

	return APIConnectionResult{Status: APIConnectionError, Err: err}
}

// parsePVEVersion parses a pve-manager version string (e.g. "9.1.9") into
// a [3]int of {major, minor, patch}. Trailing components (e.g. "~beta1") are
// ignored; missing components default to 0.
func parsePVEVersion(v string) ([3]int, error) {
	// Strip any tilde suffix (pre-release notation used in Debian versioning).
	v = strings.SplitN(v, "~", 2)[0]
	parts := strings.SplitN(v, ".", 3)
	var out [3]int
	for i := range min(len(parts), 3) {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, fmt.Errorf("component %d %q: %w", i, parts[i], err)
		}
		out[i] = n
	}
	return out, nil
}

// HTTPClient returns the *http.Client the termproxy WebSocket dialer should
// use. It mirrors the REST client: TLS certificate verification is on unless
// insecure is set (pass inst.Insecure), so a verified instance verifies its
// console connection too.
func HTTPClient(insecure bool) *http.Client {
	return newHTTPClient(insecure)
}
