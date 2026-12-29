package proxmox_test

import (
	"context"
	"io"
	"log"
	"sync"
	"testing"
	"time"

	"proxpass/internal/db"
	"proxpass/internal/models"
	"proxpass/internal/proxmox"
)

// fpWeb is the identity fingerprint the lifecycle tests give their guest.
const fpWeb = "uid:web"

// fakeDiscoverer returns whatever guest list the test currently wants, and
// counts how many times it was polled.
type fakeDiscoverer struct {
	mu     sync.Mutex
	guests []*models.Guest
	calls  int
}

func (f *fakeDiscoverer) DiscoverGuests(_ context.Context) ([]*models.Guest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	out := make([]*models.Guest, len(f.guests))
	for i, g := range f.guests {
		cp := *g
		out[i] = &cp
	}
	return out, nil
}

func (f *fakeDiscoverer) set(guests ...*models.Guest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.guests = guests
}

func (f *fakeDiscoverer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// pollInterval is short so the loop ticks several times per test.
const pollInterval = 50 * time.Millisecond

const (
	gWeb = "web"
	gDB  = "db"
	node = "pve"
)

func discoveryEnv(t *testing.T, fake *fakeDiscoverer) (db.Repository, *proxmox.Discovery) {
	t.Helper()
	repo, err := db.NewSQLiteRepository(t.TempDir() + "/d.db")
	if err != nil {
		t.Fatalf("open repository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	inst := &models.ProxmoxInstance{
		Name: node, APIURL: "https://pve:8006", Node: node,
		ConsoleTransport: models.ConsoleTransportTermProxy,
	}
	if err := repo.AddProxmoxInstance(t.Context(), inst); err != nil {
		t.Fatalf("add instance: %v", err)
	}

	d := proxmox.NewDiscovery(repo, pollInterval, log.New(io.Discard, "", 0),
		func(*models.ProxmoxInstance) proxmox.GuestDiscoverer { return fake })
	return repo, d
}

func guestNames(t *testing.T, repo db.Repository) []string {
	t.Helper()
	guests, err := repo.ListGuests(t.Context())
	if err != nil {
		t.Fatalf("list guests: %v", err)
	}
	names := make([]string, 0, len(guests))
	for _, g := range guests {
		names = append(names, g.Name)
	}
	return names
}

// The loop must poll repeatedly on its interval, not just once at startup.
func TestDiscoveryRunsOnInterval(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb,
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	_, d := discoveryEnv(t, fake)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()

	// One immediate pass plus several ticks.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && fake.callCount() < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if got := fake.callCount(); got < 3 {
		t.Errorf("discovery polled %d times, want at least 3 (an immediate pass plus ticks)", got)
	}
}

// A guest that appears on the host later must show up without a restart.
func TestDiscoveryPicksUpNewGuests(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb,
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	repo, d := discoveryEnv(t, fake)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitForGuestCount(t, repo, 1)

	// A new container is created on the Proxmox host.
	fake.set(
		&models.Guest{Type: models.GuestTypeCT, Name: gWeb, Status: models.StatusRunning, ProxmoxID: 100},
		&models.Guest{Type: models.GuestTypeCT, Name: gDB, Status: models.StatusRunning, ProxmoxID: 101},
	)
	waitForGuestCount(t, repo, 2)
}

// A guest that stops must not stay connectable: pct enter and qm terminal
// both fail against a stopped guest. It stays in the list, marked offline,
// so its grants survive the downtime.
func TestDiscoveryRemovesStoppedGuests(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(
		&models.Guest{Type: models.GuestTypeCT, Name: gWeb, Status: models.StatusRunning, ProxmoxID: 100},
		&models.Guest{Type: models.GuestTypeCT, Name: gDB, Status: models.StatusRunning, ProxmoxID: 101},
	)
	repo, d := discoveryEnv(t, fake)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitForGuestCount(t, repo, 2)

	// "db" is shut down on the host.
	fake.set(
		&models.Guest{Type: models.GuestTypeCT, Name: gWeb, Status: models.StatusRunning, ProxmoxID: 100},
		&models.Guest{Type: models.GuestTypeCT, Name: gDB, Status: models.StatusStopped, ProxmoxID: 101},
	)
	waitForOffline(t, repo, gDB)
	assertOnline(t, repo, gWeb)
}

// A guest destroyed on the host goes offline like a stopped one; it is only
// deleted once the retention window passes.
func TestDiscoveryRemovesDeletedGuests(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(
		&models.Guest{Type: models.GuestTypeCT, Name: gWeb, Status: models.StatusRunning, ProxmoxID: 100},
		&models.Guest{Type: models.GuestTypeCT, Name: gDB, Status: models.StatusRunning, ProxmoxID: 101},
	)
	repo, d := discoveryEnv(t, fake)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitForGuestCount(t, repo, 2)

	// "db" is destroyed: it is simply absent from the host's response.
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb,
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	waitForOffline(t, repo, gDB)
	assertOnline(t, repo, gWeb)
}

// A renamed guest must not appear twice.
func TestDiscoveryHandlesRename(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb,
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	repo, d := discoveryEnv(t, fake)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitForGuestCount(t, repo, 1)

	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: "webserver",
		Status: models.StatusRunning, ProxmoxID: 100,
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if names := guestNames(t, repo); len(names) == 1 && names[0] == "webserver" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("guests = %v, want exactly [webserver] after a rename", guestNames(t, repo))
}

// waitForOffline waits until the named guest is marked missing.
func waitForOffline(t *testing.T, repo db.Repository, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		guests, err := repo.ListGuests(t.Context())
		if err != nil {
			t.Fatalf("list guests: %v", err)
		}
		for _, g := range guests {
			if g.Name == name && g.MissingSince != 0 {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("guest %q was not marked offline; guests = %v", name, guestNames(t, repo))
}

// assertOnline fails unless the named guest is listed and not missing.
func assertOnline(t *testing.T, repo db.Repository, name string) {
	t.Helper()
	guests, _ := repo.ListGuests(t.Context())
	for _, g := range guests {
		if g.Name == name {
			if g.MissingSince != 0 {
				t.Errorf("guest %q is offline, want online", name)
			}
			return
		}
	}
	t.Errorf("guest %q is not listed", name)
}

func waitForGuestCount(t *testing.T, repo db.Repository, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(guestNames(t, repo)) == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("guests = %v, want %d of them", guestNames(t, repo), want)
}

// A guest that is stopped for a while must keep its grants. Deleting them on
// the first poll that sees it stopped meant a reboot window or a month of
// maintenance cost every client its access.
func TestDiscoveryKeepsGrantsOfAStoppedGuest(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb, IdentityFingerprint: fpWeb,
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	repo, d := discoveryEnv(t, fake)
	ctx := t.Context()

	if err := d.RunOnce(ctx); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	guests, err := repo.ListGuests(ctx)
	if err != nil || len(guests) != 1 {
		t.Fatalf("guests after first pass = %v, %v", guests, err)
	}
	web := guests[0]
	alice := &models.Client{Name: "alice", PublicKeys: []string{"k"}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if err := repo.GrantClientAccess(ctx, alice.ID, []int64{web.ID}); err != nil {
		t.Fatal(err)
	}

	// The guest is shut down, then the poll runs again.
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb, IdentityFingerprint: fpWeb,
		Status: models.StatusStopped, ProxmoxID: 100,
	})
	if err := d.RunOnce(ctx); err != nil {
		t.Fatalf("second pass: %v", err)
	}

	rules, err := repo.ListAccessRules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 {
		t.Fatalf("access rules after the guest stopped = %d, want the grant kept", len(rules))
	}
	// ...but while it is down nobody can connect.
	if ok, err := repo.HasAccess(ctx, alice.ID, web.ID); err != nil || ok {
		t.Fatalf("HasAccess on a stopped guest = %v, %v; want false", ok, err)
	}

	// It comes back: same row, grant live again.
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb, IdentityFingerprint: fpWeb,
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	if err := d.RunOnce(ctx); err != nil {
		t.Fatalf("third pass: %v", err)
	}
	if ok, err := repo.HasAccess(ctx, alice.ID, web.ID); err != nil || !ok {
		t.Fatalf("HasAccess after the guest restarted = %v, %v; want true", ok, err)
	}
}

// A new guest that reuses a destroyed guest's vmid must not inherit its
// grants, even when the destruction and re-creation fall inside one poll.
func TestDiscoveryDoesNotLetARecreatedVMIDInheritGrants(t *testing.T) {
	fake := &fakeDiscoverer{}
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: gWeb, IdentityFingerprint: "uid:old",
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	repo, d := discoveryEnv(t, fake)
	ctx := t.Context()

	if err := d.RunOnce(ctx); err != nil {
		t.Fatalf("first pass: %v", err)
	}
	guests, _ := repo.ListGuests(ctx)
	alice := &models.Client{Name: "alice", PublicKeys: []string{"k"}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if err := repo.GrantClientAccess(ctx, alice.ID, []int64{guests[0].ID}); err != nil {
		t.Fatal(err)
	}

	// Same vmid, running again at the next poll, but it is a different guest.
	fake.set(&models.Guest{
		Type: models.GuestTypeCT, Name: "attacker-box", IdentityFingerprint: "uid:new",
		Status: models.StatusRunning, ProxmoxID: 100,
	})
	if err := d.RunOnce(ctx); err != nil {
		t.Fatalf("second pass: %v", err)
	}

	all, _ := repo.ListGuests(ctx)
	for _, g := range all {
		if g.Name != "attacker-box" {
			continue
		}
		if ok, err := repo.HasAccess(ctx, alice.ID, g.ID); err != nil || ok {
			t.Fatalf("the new guest inherited alice's grant: %v, %v", ok, err)
		}
		return
	}
	t.Fatal("the new guest was not stored")
}
