package testenv

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

const apiDataKey = "data"

// MockAPIServer simulates the Proxmox VE REST API.
type MockAPIServer struct {
	mu         sync.RWMutex
	nodes      map[string]*mockNode // node name → guests
	token      string               // expected "tokenID=tokenSecret"
	localNode  string               // the node reported as local in cluster/status
	server     *httptest.Server     // non-nil for test mode (httptest)
	httpServer *http.Server         // non-nil for standalone mode

	// termProxy records the most recent vncwebsocket session so tests can
	// assert on the termproxy protocol exchange.
	termProxy         *TermProxyTranscript
	termProxyGreeting string
}

type mockNode struct {
	LXC         []mockGuest
	QEMU        []mockGuest
	TermProxies map[string]mockTermProxy // key: "lxc/<vmid>" or "qemu/<vmid>"
}

type mockTermProxy struct {
	Ticket string
	Port   int
}

type mockGuest struct {
	VMID   int    `json:"vmid"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// Unprivileged is served by the lxc config endpoint as the integer 1
	// (unprivileged) or, when false, by omitting the key -- matching how a
	// real Proxmox reports a privileged container. Ignored for QEMU.
	Unprivileged bool `json:"-"`
	// Meta is served as the config's "meta" property (the creation-time
	// identity Proxmox records, e.g. "ctime=1700000000,uid=abc"). Empty
	// omits the key, as a guest created before Proxmox 8.x would.
	Meta string `json:"-"`
	// SMBIOS1 is served as the QEMU config's "smbios1" property.
	SMBIOS1 string `json:"-"`
}

// NewMockAPIServer creates a mock Proxmox API server with the given
// API token for authentication. Call AddNode/AddLXC/AddQEMU to
// populate it, then use URL() to point an APIClient at it.
func NewMockAPIServer(tokenID, tokenSecret string) *MockAPIServer {
	m := &MockAPIServer{
		nodes: make(map[string]*mockNode),
		token: tokenID + "=" + tokenSecret,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/version", m.handleVersion)
	mux.HandleFunc("/api2/json/nodes", m.handleNodes)
	// Use a catch-all pattern and parse the path manually for
	// /api2/json/nodes/{node}/lxc, /api2/json/nodes/{node}/qemu,
	// and /api2/json/nodes/{node}/{lxc|qemu}/{vmid}/termproxy
	mux.HandleFunc("/api2/json/nodes/", m.handleNodePaths)
	mux.HandleFunc("/api2/json/cluster/status", m.handleClusterStatus)
	m.server = httptest.NewTLSServer(mux)
	return m
}

func (m *MockAPIServer) URL() string {
	return m.server.URL
}

func (m *MockAPIServer) Close() {
	if m.server != nil {
		m.server.Close()
	}
	if m.httpServer != nil {
		_ = m.httpServer.Shutdown(context.Background())
	}
}

// Handler returns the underlying http.Handler for standalone use.
func (m *MockAPIServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/version", m.handleVersion)
	mux.HandleFunc("/api2/json/nodes", m.handleNodes)
	mux.HandleFunc("/api2/json/nodes/", m.handleNodePaths)
	mux.HandleFunc("/api2/json/cluster/status", m.handleClusterStatus)
	return mux
}

// LoadFromConfig populates the mock API server from a MockConfig.
func (m *MockAPIServer) LoadFromConfig(cfg *MockConfig) {
	for _, node := range cfg.Nodes {
		for _, g := range node.Guests {
			switch g.Type {
			case guestTypeLXC:
				m.AddLXC(node.Name, g.VMID, g.Name, g.Status)
			case guestTypeQEMU:
				m.AddQEMU(node.Name, g.VMID, g.Name, g.Status)
			}
		}
	}
}

// NewMockAPIServerStandalone creates a mock API server that will
// listen on a fixed address (e.g. ":8006") using plain HTTP.
// Call ListenAndServe to start it. For unit tests, use
// NewMockAPIServer which uses httptest on a random port.
func NewMockAPIServerStandalone(tokenID, tokenSecret string) *MockAPIServer {
	return &MockAPIServer{
		nodes: make(map[string]*mockNode),
		token: tokenID + "=" + tokenSecret,
	}
}

// ListenAndServe starts the mock API on the given address using
// plain HTTP. It blocks until the server is shut down.
func (m *MockAPIServer) ListenAndServe(addr string) error {
	m.httpServer = &http.Server{
		Addr:              addr,
		Handler:           m.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	return m.httpServer.Serve(ln)
}

// SetLocalNode marks a node as the "local" node returned by
// GET /api2/json/cluster/status. This simulates which Proxmox host
// the --api-url points at.
func (m *MockAPIServer) SetLocalNode(node string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.localNode = node
	// Ensure the node exists in the map.
	m.ensureNode(node)
}

// AddLXC adds a mock LXC container to a node. The container is privileged
// (unprivileged=false); use AddLXCUnprivileged for the other case.
func (m *MockAPIServer) AddLXC(node string, vmid int, name, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	n.LXC = append(n.LXC, mockGuest{VMID: vmid, Name: name, Status: status})
}

// AddLXCUnprivileged adds a mock unprivileged LXC container, whose config
// endpoint reports unprivileged=1.
func (m *MockAPIServer) AddLXCUnprivileged(node string, vmid int, name, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	n.LXC = append(n.LXC, mockGuest{VMID: vmid, Name: name, Status: status, Unprivileged: true})
}

// AddQEMU adds a mock QEMU VM to a node.
func (m *MockAPIServer) AddQEMU(node string, vmid int, name, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	n.QEMU = append(n.QEMU, mockGuest{VMID: vmid, Name: name, Status: status})
}

// AddLXCWithMeta adds a mock LXC container whose config reports the given
// "meta" property.
func (m *MockAPIServer) AddLXCWithMeta(node string, vmid int, name, status, meta string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	n.LXC = append(n.LXC, mockGuest{VMID: vmid, Name: name, Status: status, Meta: meta})
}

// AddQEMUWithMeta adds a mock QEMU VM whose config reports the given "meta"
// property.
func (m *MockAPIServer) AddQEMUWithMeta(node string, vmid int, name, status, meta string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	n.QEMU = append(n.QEMU, mockGuest{VMID: vmid, Name: name, Status: status, Meta: meta})
}

// AddQEMUWithSMBIOS adds a mock QEMU VM whose config has no "meta" but the
// given "smbios1" property (e.g. "uuid=1234,manufacturer=...").
func (m *MockAPIServer) AddQEMUWithSMBIOS(node string, vmid int, name, status, smbios1 string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	n.QEMU = append(n.QEMU, mockGuest{VMID: vmid, Name: name, Status: status, SMBIOS1: smbios1})
}

// RenameGuest renames a mock guest, leaving everything else (its meta
// included) alone, as a rename in Proxmox does.
func (m *MockAPIServer) RenameGuest(node, kind string, vmid int, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	list := n.LXC
	if kind == guestTypeQEMU {
		list = n.QEMU
	}
	for i := range list {
		if list[i].VMID == vmid {
			list[i].Name = name
		}
	}
}

// AddTermProxy registers a mock termproxy ticket for a guest.
// kind must be "lxc" or "qemu".
func (m *MockAPIServer) AddTermProxy(node, kind string, vmid int, ticket string, port int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.ensureNode(node)
	if n.TermProxies == nil {
		n.TermProxies = make(map[string]mockTermProxy)
	}
	key := fmt.Sprintf("%s/%d", kind, vmid)
	n.TermProxies[key] = mockTermProxy{Ticket: ticket, Port: port}
}

func (m *MockAPIServer) ensureNode(name string) *mockNode {
	if m.nodes[name] == nil {
		m.nodes[name] = &mockNode{
			TermProxies: make(map[string]mockTermProxy),
		}
	}
	return m.nodes[name]
}

func (m *MockAPIServer) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	expected := "PVEAPIToken=" + m.token
	if auth != expected {
		http.Error(w, `{"errors":{"username":"invalid credentials"}}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func (m *MockAPIServer) handleNodes(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(w, r) {
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	type nodeEntry struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	var entries []nodeEntry
	for name := range m.nodes {
		entries = append(entries, nodeEntry{Node: name, Status: "online"})
	}
	writeJSON(w, map[string]any{apiDataKey: entries})
}

// handleVersion serves GET /api2/json/version. It requires auth, so a wrong
// token yields 401 -- which lets a test exercise the "TLS ok, auth rejected"
// classification. The version is new enough to satisfy CheckTermProxySupport.
func (m *MockAPIServer) handleVersion(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(w, r) {
		return
	}
	writeJSON(w, map[string]any{apiDataKey: map[string]string{
		"version": "9.1.9",
		"release": "9.1",
	}})
}

func (m *MockAPIServer) handleClusterStatus(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(w, r) {
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	type clusterEntry struct {
		Type  string `json:"type"`
		Name  string `json:"name"`
		Local int    `json:"local"`
	}
	var entries []clusterEntry
	for name := range m.nodes {
		local := 0
		if name == m.localNode {
			local = 1
		}
		entries = append(entries, clusterEntry{Type: "node", Name: name, Local: local})
	}
	writeJSON(w, map[string]any{apiDataKey: entries})
}

// handleNodePaths dispatches /api2/json/nodes/{node}/... requests:
//   - GET  /api2/json/nodes/{node}/lxc      → list LXC guests
//   - GET  /api2/json/nodes/{node}/qemu     → list QEMU guests
//   - POST /api2/json/nodes/{node}/{lxc|qemu}/{vmid}/termproxy → create termproxy ticket
func (m *MockAPIServer) handleNodePaths(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(w, r) {
		return
	}

	// Strip prefix: /api2/json/nodes/
	path := strings.TrimPrefix(r.URL.Path, "/api2/json/nodes/")
	parts := strings.Split(path, "/")

	if len(parts) < 2 {
		http.NotFound(w, r)
		return
	}
	nodeName := parts[0]

	// /api2/json/nodes/{node}/{lxc|qemu}/{vmid}/termproxy
	if len(parts) == 4 && parts[3] == "termproxy" && r.Method == http.MethodPost {
		m.handleTermProxy(w, r, nodeName, parts[1], parts[2])
		return
	}

	// /api2/json/nodes/{node}/{lxc|qemu}/{vmid}/vncwebsocket
	if len(parts) == 4 && parts[3] == "vncwebsocket" {
		m.handleVNCWebSocket(w, r)
		return
	}

	// /api2/json/nodes/{node}/{lxc|qemu}/{vmid}/config
	if len(parts) == 4 && (parts[1] == guestTypeLXC || parts[1] == guestTypeQEMU) &&
		parts[3] == "config" && r.Method == http.MethodGet {
		m.handleGuestConfig(w, r, nodeName, parts[1], parts[2])
		return
	}

	// /api2/json/nodes/{node}/lxc or /api2/json/nodes/{node}/qemu
	if len(parts) == 2 {
		m.handleNodeGuests(w, r, nodeName, parts[1])
		return
	}

	http.NotFound(w, r)
}

func (m *MockAPIServer) handleNodeGuests(w http.ResponseWriter, _ *http.Request, nodeName, kind string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n := m.nodes[nodeName]
	if n == nil {
		writeJSON(w, map[string]any{apiDataKey: []any{}})
		return
	}

	var guests []mockGuest
	switch kind {
	case guestTypeLXC:
		guests = n.LXC
	case guestTypeQEMU:
		guests = n.QEMU
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}

	writeJSON(w, map[string]any{apiDataKey: guests})
}

// handleGuestConfig serves GET /api2/json/nodes/{node}/{lxc|qemu}/{vmid}/config.
//
// It mirrors Proxmox: an unprivileged container reports "unprivileged": 1,
// while a privileged one OMITS the key entirely, and "meta" is present only
// when the guest has one. A guest the mock does not know is a 404, as a real
// node would answer for a nonexistent vmid.
func (m *MockAPIServer) handleGuestConfig(w http.ResponseWriter, r *http.Request, nodeName, kind, vmidStr string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n := m.nodes[nodeName]
	if n == nil {
		http.NotFound(w, r)
		return
	}
	list := n.LXC
	if kind == guestTypeQEMU {
		list = n.QEMU
	}
	for _, g := range list {
		if fmt.Sprintf("%d", g.VMID) != vmidStr {
			continue
		}
		cfg := map[string]any{}
		if g.Unprivileged && kind == guestTypeLXC {
			cfg["unprivileged"] = 1
		}
		if g.Meta != "" {
			cfg["meta"] = g.Meta
		}
		if g.SMBIOS1 != "" && kind == guestTypeQEMU {
			cfg["smbios1"] = g.SMBIOS1
		}
		writeJSON(w, map[string]any{apiDataKey: cfg})
		return
	}
	http.NotFound(w, r)
}

func (m *MockAPIServer) handleTermProxy(w http.ResponseWriter, _ *http.Request, nodeName, kind, vmidStr string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n := m.nodes[nodeName]
	if n == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	key := fmt.Sprintf("%s/%s", kind, vmidStr)
	tp, ok := n.TermProxies[key]
	if !ok {
		http.Error(w, "termproxy not configured for this guest", http.StatusNotFound)
		return
	}

	// Proxmox returns port as a JSON string, not a number.
	writeJSON(w, map[string]any{
		apiDataKey: map[string]any{
			"ticket": tp.Ticket,
			"port":   fmt.Sprintf("%d", tp.Port),
			"user":   "root@pam",
		},
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
