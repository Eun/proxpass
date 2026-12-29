package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxpass/internal/models"
)

const (
	testKey          = "key"
	testClientName   = "alice"
	testInstanceName = "pve1"
	testActor        = "admin"
	testTokenID      = "user@pam!token"
	testTokenSecret  = "secret"
	// testGrantee is the client used wherever a test needs a subject to
	// grant something to, as distinct from testClientName.
	testGrantee = "bob"
	// testClientUpper is testClientName in another case, for the tests
	// about names that differ only that way.
	testClientUpper = "Alice"
	testGroupName   = "ops"
	testNodeName    = "rome"
	testNodeURL     = "https://rome:8006"
)

// newTestRepo returns a repository for the backend under test.
//
// Every test in this file goes through here, so pointing it at Postgres runs
// the entire suite against Postgres -- the behavior is asserted once and both
// backends must satisfy it. That matters more than it sounds: the failure mode
// of a two-backend port is a query that happens to work on the one the tests
// use, and a single shared suite is what makes that impossible.
//
// Postgres is used when PROXPASS_TEST_POSTGRES_DSN is set; otherwise SQLite,
// so the default `go test ./...` needs no server. CI and the release build
// both set it.
func newTestRepo(t *testing.T) Repository {
	t.Helper()
	if dsn := os.Getenv(testPostgresDSNEnv); dsn != "" {
		return newTestPostgresRepo(t, dsn)
	}

	f, err := os.CreateTemp("", "proxpass-test-*.db")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	t.Cleanup(func() { _ = os.Remove(f.Name()) })

	repo, err := NewSQLiteRepository(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	return repo
}

// testPostgresDSNEnv names a Postgres server the tests may use.
const testPostgresDSNEnv = "PROXPASS_TEST_POSTGRES_DSN"

// newTestPostgresRepo gives each test its own schema on the shared server.
//
// A fresh schema rather than a fresh database: creating a database is slow and
// cannot run inside a transaction, while a schema is cheap and gives the same
// isolation. search_path makes the unqualified names in the migrations and
// queries resolve to it, so nothing in the production code needs to know.
func newTestPostgresRepo(t *testing.T, dsn string) Repository {
	t.Helper()
	schema := fmt.Sprintf("test_%d_%d", os.Getpid(), nextSchemaID.Add(1))

	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("opening postgres: %v", err)
	}
	defer func() { _ = admin.Close() }()
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("creating schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return
		}
		defer func() { _ = db.Close() }()
		_, _ = db.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	})

	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	repo, err := NewRepository(dsn + sep + "search_path=" + schema)
	if err != nil {
		t.Fatalf("opening repository on schema %s: %v", schema, err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	return repo
}

// nextSchemaID keeps parallel tests from colliding on a schema name.
var nextSchemaID atomic.Int64

func TestProxmoxInstances(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	const fingerprint = "SHA256:abc123+/pinnedhostkey"
	inst := &models.ProxmoxInstance{
		Name:           testInstanceName,
		APIURL:         "https://pve1.local:8006",
		APITokenID:     testTokenID,
		APITokenSecret: testTokenSecret,
		// Deliberately asymmetric: the two insecure flags are independent, so
		// the round-trip must not conflate them.
		InsecureTLS:     true,
		InsecureSSH:     false,
		SSHHost:         "pve1.local",
		SSHPort:         22,
		SSHUser:         "root",
		SSHFingerprints: []string{fingerprint},
	}
	if err := repo.AddProxmoxInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if inst.ID == 0 {
		t.Fatal("expected non-zero ID after insert")
	}

	list, err := repo.ListProxmoxInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != testInstanceName {
		t.Fatalf("unexpected list: %+v", list)
	}
	// The new security fields must survive the round-trip, independently.
	if !list[0].InsecureTLS || list[0].InsecureSSH {
		t.Errorf("insecure flags did not round-trip independently: %+v", list[0])
	}
	if len(list[0].SSHFingerprints) != 1 || list[0].SSHFingerprints[0] != fingerprint {
		t.Errorf("ssh fingerprints = %q, want [%q]", list[0].SSHFingerprints, fingerprint)
	}

	// Pin several and confirm the list round-trips in order: the column stores
	// them newline-joined, so this exercises the encode/decode path too.
	inst.SSHFingerprints = []string{fingerprint, "SHA256:second", "SHA256:third"}
	if err := repo.UpdateProxmoxInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	list, _ = repo.ListProxmoxInstances(ctx)
	if got := list[0].SSHFingerprints; len(got) != 3 ||
		got[0] != fingerprint || got[1] != "SHA256:second" || got[2] != "SHA256:third" {
		t.Errorf("multiple fingerprints did not round-trip: %q", got)
	}

	inst.Name = "pve1-updated"
	// Flip both: TLS now verified, SSH now insecure -- proves the UPDATE writes
	// each column from its own field.
	inst.InsecureTLS = false
	inst.InsecureSSH = true
	inst.SSHFingerprints = nil
	if err := repo.UpdateProxmoxInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}

	list, _ = repo.ListProxmoxInstances(ctx)
	if list[0].Name != "pve1-updated" {
		t.Fatalf("update failed: %+v", list[0])
	}
	if list[0].InsecureTLS || !list[0].InsecureSSH || len(list[0].SSHFingerprints) != 0 {
		t.Errorf("update did not persist the flipped security fields: %+v", list[0])
	}

	if err := repo.RemoveProxmoxInstance(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	list, _ = repo.ListProxmoxInstances(ctx)
	if len(list) != 0 {
		t.Fatal("expected empty list after remove")
	}
}

// Instances must come back ordered by id, so the listing is stable rather
// than whatever order SQLite happened to return.
//
// The names here are deliberately in the reverse of their id order: sorting
// by id and sorting by name would otherwise be indistinguishable, and a test
// that cannot tell them apart would pass against either.
//
// Honest limitation: this test cannot detect ORDER BY being dropped
// altogether, because SQLite returns rows in rowid order for a simple table
// scan and so happens to agree. It pins the order against a *wrong* order
// (by name, or descending), which is the realistic regression. The guarantee
// against no ORDER BY is the SQL itself: the order is unspecified without
// it, and a later index or query-plan change could expose that.
func TestListProxmoxInstancesIsOrderedByID(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	for _, name := range []string{"zulu", "yankee", "xray", "whiskey"} {
		inst := &models.ProxmoxInstance{
			Name:           name,
			APIURL:         "https://" + name + ":8006",
			APITokenID:     testTokenID,
			APITokenSecret: testTokenSecret,
			Node:           name,
		}
		if err := repo.AddProxmoxInstance(ctx, inst); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
	}

	list, err := repo.ListProxmoxInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("got %d instances, want 4", len(list))
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].ID >= list[i].ID {
			t.Errorf("not ordered by id: index %d has id %d, index %d has id %d",
				i-1, list[i-1].ID, i, list[i].ID)
		}
	}
	// Insertion order and id order coincide here, so the names pin down
	// which order was actually applied.
	want := []string{"zulu", "yankee", "xray", "whiskey"}
	for i, w := range want {
		if list[i].Name != w {
			t.Errorf("position %d = %q, want %q (full order: %s)",
				i, list[i].Name, w, instanceNames(list))
		}
	}
}

// Removing an instance must not disturb the order of the rest. SQLite can
// reuse a freed rowid for the next insert, which is the case where an
// unordered query visibly reorders itself.
func TestListProxmoxInstancesStaysOrderedAfterRemoval(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	ids := make([]int64, 0, 3)
	for _, name := range []string{"alpha", "bravo", "charlie"} {
		inst := &models.ProxmoxInstance{
			Name: name, APIURL: "https://" + name + ":8006",
			APITokenID: testTokenID, APITokenSecret: testTokenSecret, Node: name,
		}
		if err := repo.AddProxmoxInstance(ctx, inst); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
		ids = append(ids, inst.ID)
	}

	// Drop the middle one and add another, which may take the freed rowid.
	if err := repo.RemoveProxmoxInstance(ctx, ids[1]); err != nil {
		t.Fatalf("remove: %v", err)
	}
	added := &models.ProxmoxInstance{
		Name: "delta", APIURL: "https://delta:8006",
		APITokenID: testTokenID, APITokenSecret: testTokenSecret, Node: "delta",
	}
	if err := repo.AddProxmoxInstance(ctx, added); err != nil {
		t.Fatalf("add delta: %v", err)
	}

	list, err := repo.ListProxmoxInstances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].ID >= list[i].ID {
			t.Errorf("not ordered by id after removal (%s)", instanceNames(list))
		}
	}
}

func instanceNames(list []*models.ProxmoxInstance) string {
	names := make([]string, 0, len(list))
	for _, i := range list {
		names = append(names, fmt.Sprintf("%d:%s", i.ID, i.Name))
	}
	return strings.Join(names, " ")
}

func TestGuestUpsert(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	g := &models.Guest{Type: models.GuestTypeCT, Name: "web1", Status: models.StatusRunning, ProxmoxID: 100, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g); err != nil {
		t.Fatal(err)
	}
	if g.ID == 0 {
		t.Fatal("expected non-zero ID")
	}

	// Upsert same proxmox_id+instance_id should update
	g2 := &models.Guest{Type: models.GuestTypeCT, Name: "web1-renamed", Status: models.StatusStopped, ProxmoxID: 100, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g2); err != nil {
		t.Fatal(err)
	}
	if g2.ID != g.ID {
		t.Fatalf("expected same ID on upsert, got %d vs %d", g2.ID, g.ID)
	}

	fetched, err := repo.GetGuestByID(ctx, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fetched.Name != "web1-renamed" || fetched.Status != models.StatusStopped {
		t.Fatalf("upsert didn't update: %+v", fetched)
	}
}

// TestGuestUnprivilegedRoundTrip verifies the unprivileged flag survives insert,
// read-back and a privilege-changing upsert. A privileged container must read
// back false so the command path does not hand nsenter -U, which would EINVAL.
func TestGuestUnprivilegedRoundTrip(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// A privileged container: Unprivileged defaults to false.
	priv := &models.Guest{Type: models.GuestTypeCT, Name: "priv", Status: models.StatusRunning, ProxmoxID: 145, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, priv); err != nil {
		t.Fatal(err)
	}
	fetched, err := repo.GetGuestByID(ctx, priv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fetched.Unprivileged {
		t.Errorf("privileged guest read back Unprivileged=true, want false")
	}

	// An unprivileged container persists and reads back true.
	unpriv := &models.Guest{
		Type: models.GuestTypeCT, Name: "unpriv", Status: models.StatusRunning,
		ProxmoxID: 146, InstanceID: 1, Unprivileged: true,
	}
	if err := repo.UpsertGuest(ctx, unpriv); err != nil {
		t.Fatal(err)
	}
	fetched, err = repo.GetGuestByID(ctx, unpriv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !fetched.Unprivileged {
		t.Errorf("unprivileged guest read back Unprivileged=false, want true")
	}

	// A later upsert must update the flag (e.g. a CT rebuilt as unprivileged).
	flipped := &models.Guest{
		Type: models.GuestTypeCT, Name: "priv", Status: models.StatusRunning,
		ProxmoxID: 145, InstanceID: 1, Unprivileged: true,
	}
	if err := repo.UpsertGuest(ctx, flipped); err != nil {
		t.Fatal(err)
	}
	if flipped.ID != priv.ID {
		t.Fatalf("expected same row on upsert, got %d vs %d", flipped.ID, priv.ID)
	}
	fetched, err = repo.GetGuestByID(ctx, priv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !fetched.Unprivileged {
		t.Errorf("upsert did not update Unprivileged to true")
	}

	// ListGuests reports the flag too.
	list, err := repo.ListGuests(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range list {
		if g.ProxmoxID == 146 && !g.Unprivileged {
			t.Errorf("ListGuests: container 146 lost its Unprivileged flag")
		}
	}
}

func TestClients(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	c := &models.Client{Name: testClientName, PublicKeys: []string{"ssh-ed25519 AAAA..."}, GroupIDs: []int64{1, 2}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if c.ID == 0 {
		t.Fatal("expected non-zero ID")
	}

	got, err := repo.GetClientByName(ctx, testClientName)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.PublicKeys) != 1 || len(got.GroupIDs) != 2 {
		t.Fatalf("unexpected client: %+v", got)
	}

	c.Name = testClientName + "-updated"
	if err := repo.UpdateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, _ = repo.GetClientByName(ctx, testClientName+"-updated")
	if got == nil {
		t.Fatal("expected to find updated client")
	}

	if err := repo.RemoveClient(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	_, err = repo.GetClientByName(ctx, testClientName+"-updated")
	if err == nil {
		t.Fatal("expected error after remove")
	}
}

func TestGroups(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	g := &models.Group{Name: "devs", ClientIDs: []int64{10, 20}}
	if err := repo.AddGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if g.ID == 0 {
		t.Fatal("expected non-zero ID")
	}

	g.Name = "developers"
	if err := repo.UpdateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}

	if err := repo.RemoveGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
}

func TestAccessRules(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// Setup: client + guests
	c := &models.Client{Name: testGrantee, PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}

	g1 := &models.Guest{Type: models.GuestTypeVM, Name: "vm1", Status: models.StatusRunning, ProxmoxID: 200, InstanceID: 1}
	g2 := &models.Guest{Type: models.GuestTypeVM, Name: "vm2", Status: models.StatusRunning, ProxmoxID: 201, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g1); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertGuest(ctx, g2); err != nil {
		t.Fatal(err)
	}

	// Grant client access to both guests
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{g1.ID, g2.ID}); err != nil {
		t.Fatal(err)
	}

	ok, err := repo.HasAccess(ctx, c.ID, g1.ID)
	if err != nil || !ok {
		t.Fatal("expected access to g1")
	}

	// Revoke access to g1
	if err := repo.RevokeClientAccess(ctx, c.ID, g1.ID); err != nil {
		t.Fatal(err)
	}
	ok, _ = repo.HasAccess(ctx, c.ID, g1.ID)
	if ok {
		t.Fatal("expected no access to g1 after revoke")
	}

	// g2 should still be accessible
	ok, _ = repo.HasAccess(ctx, c.ID, g2.ID)
	if !ok {
		t.Fatal("expected access to g2")
	}
}

func TestGroupAccessRules(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// Create a group
	grp := &models.Group{Name: testGroupName, ClientIDs: []int64{}}
	if err := repo.AddGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}

	// Create client in that group
	c := &models.Client{Name: "carol", PublicKeys: []string{testKey}, GroupIDs: []int64{grp.ID}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}

	g := &models.Guest{Type: models.GuestTypeCT, Name: "ct1", Status: models.StatusRunning, ProxmoxID: 300, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g); err != nil {
		t.Fatal(err)
	}

	// No access yet
	ok, _ := repo.HasAccess(ctx, c.ID, g.ID)
	if ok {
		t.Fatal("expected no access before grant")
	}

	// Grant group access
	if err := repo.GrantGroupAccess(ctx, grp.ID, []int64{g.ID}); err != nil {
		t.Fatal(err)
	}

	ok, err := repo.HasAccess(ctx, c.ID, g.ID)
	if err != nil || !ok {
		t.Fatal("expected access via group")
	}

	// Revoke
	if err := repo.RevokeGroupAccess(ctx, grp.ID, g.ID); err != nil {
		t.Fatal(err)
	}
	ok, _ = repo.HasAccess(ctx, c.ID, g.ID)
	if ok {
		t.Fatal("expected no access after group revoke")
	}
}

func TestDefaultPolicy(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// Empty policy by default
	policy, err := repo.GetDefaultPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.AuthorizedClientIDs) != 0 || len(policy.AuthorizedGroupIDs) != 0 {
		t.Fatal("expected empty default policy")
	}

	// Create client + guest
	c := &models.Client{Name: "dave", PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	g := &models.Guest{Type: models.GuestTypeVM, Name: "vm5", Status: models.StatusRunning, ProxmoxID: 500, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g); err != nil {
		t.Fatal(err)
	}

	// No explicit rules, no default policy -> no access
	ok, _ := repo.HasAccess(ctx, c.ID, g.ID)
	if ok {
		t.Fatal("expected no access with empty policy")
	}

	// Set default policy to allow this client
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{
		AuthorizedClientIDs: []int64{c.ID},
	}); err != nil {
		t.Fatal(err)
	}

	ok, _ = repo.HasAccess(ctx, c.ID, g.ID)
	if !ok {
		t.Fatal("expected access via default policy")
	}

	// Override policy to remove client
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{}); err != nil {
		t.Fatal(err)
	}
	ok, _ = repo.HasAccess(ctx, c.ID, g.ID)
	if ok {
		t.Fatal("expected no access after policy cleared")
	}
}

func TestDefaultPolicyGroupAccess(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	grp := &models.Group{Name: "team", ClientIDs: []int64{}}
	if err := repo.AddGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}

	c := &models.Client{Name: "eve", PublicKeys: []string{testKey}, GroupIDs: []int64{grp.ID}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}

	g := &models.Guest{Type: models.GuestTypeCT, Name: "ct9", Status: models.StatusRunning, ProxmoxID: 900, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g); err != nil {
		t.Fatal(err)
	}

	// Default policy grants group
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{
		AuthorizedGroupIDs: []int64{grp.ID},
	}); err != nil {
		t.Fatal(err)
	}

	ok, err := repo.HasAccess(ctx, c.ID, g.ID)
	if err != nil || !ok {
		t.Fatal("expected access via default policy group")
	}
}

// Regression: a client added to a group from the GROUP side (groups.client_ids,
// e.g. the UI's group "Members" field) -- leaving the client's own group_ids
// empty -- must still reach what the default policy grants that group.
//
// This was the production bug: tobias was a member of "admins" via the group's
// member list, "admins" was authorized by the default policy, yet he could reach
// nothing, because HasAccess only read clients.group_ids. Naming the CLIENT in
// the policy worked (a different tier), which is exactly the asymmetry reported.
func TestDefaultPolicyGroupAccessFromTheGroupSide(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// A client in NO groups, as far as its own row is concerned.
	c := &models.Client{Name: "grpmember", PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}

	// The membership is recorded on the GROUP side only.
	grp := &models.Group{Name: "admins", ClientIDs: []int64{c.ID}}
	if err := repo.AddGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}

	g := &models.Guest{Type: models.GuestTypeCT, Name: "ct10", Status: models.StatusRunning, ProxmoxID: 1000, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g); err != nil {
		t.Fatal(err)
	}

	// The default policy authorizes the group.
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{
		AuthorizedGroupIDs: []int64{grp.ID},
	}); err != nil {
		t.Fatal(err)
	}

	ok, err := repo.HasAccess(ctx, c.ID, g.ID)
	if err != nil {
		t.Fatalf("HasAccess: %v", err)
	}
	if !ok {
		t.Fatal("client is a group member (group side) and the default policy " +
			"authorizes the group, but HasAccess denied access")
	}
}

// The same asymmetry for a direct GROUP access rule (not the default policy):
// membership recorded on the group side must satisfy a group access rule too.
func TestGroupAccessRuleFromTheGroupSide(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	c := &models.Client{Name: "grpmember2", PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	grp := &models.Group{Name: "ops", ClientIDs: []int64{c.ID}}
	if err := repo.AddGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}
	g := &models.Guest{Type: models.GuestTypeCT, Name: "ct11", Status: models.StatusRunning, ProxmoxID: 1100, InstanceID: 1}
	if err := repo.UpsertGuest(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := repo.GrantGroupAccess(ctx, grp.ID, []int64{g.ID}); err != nil {
		t.Fatal(err)
	}

	ok, err := repo.HasAccess(ctx, c.ID, g.ID)
	if err != nil {
		t.Fatalf("HasAccess: %v", err)
	}
	if !ok {
		t.Fatal("client is a group member (group side) with a group access rule, but access was denied")
	}
}

// The default policy grants NODE access only when its node_access flag is on.
// With it off (the default), a policy-covered client reaches no node; with it on,
// it reaches every node. A group-authorized client is covered the same way.
func TestDefaultPolicyNodeAccessIsOptIn(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	c := &models.Client{Name: "policyclient", PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	grp := &models.Group{Name: "policygroup", ClientIDs: []int64{}}
	if err := repo.AddGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}
	member := &models.Client{Name: "policymember", PublicKeys: []string{testKey}, GroupIDs: []int64{grp.ID}}
	if err := repo.AddClient(ctx, member); err != nil {
		t.Fatal(err)
	}
	inst := &models.ProxmoxInstance{Name: "rome", APIURL: testNodeURL, APITokenID: "t", APITokenSecret: "s", Node: "rome"}
	if err := repo.AddProxmoxInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}

	// Policy authorizes the client and the group, but node_access is OFF.
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{
		AuthorizedClientIDs: []int64{c.ID},
		AuthorizedGroupIDs:  []int64{grp.ID},
		NodeAccess:          false,
	}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := repo.HasInstanceAccess(ctx, c.ID, inst.ID); ok {
		t.Fatal("node_access off: a policy-covered client must NOT reach a node")
	}
	if ok, _ := repo.HasInstanceAccess(ctx, member.ID, inst.ID); ok {
		t.Fatal("node_access off: a policy-covered group member must NOT reach a node")
	}

	// Turn node_access ON.
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{
		AuthorizedClientIDs: []int64{c.ID},
		AuthorizedGroupIDs:  []int64{grp.ID},
		NodeAccess:          true,
	}); err != nil {
		t.Fatal(err)
	}
	// The flag round-trips.
	got, err := repo.GetDefaultPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NodeAccess {
		t.Fatal("node_access did not persist")
	}
	if ok, err := repo.HasInstanceAccess(ctx, c.ID, inst.ID); err != nil || !ok {
		t.Fatalf("node_access on: a policy-covered client should reach the node (ok=%v err=%v)", ok, err)
	}
	if ok, err := repo.HasInstanceAccess(ctx, member.ID, inst.ID); err != nil || !ok {
		t.Fatalf("node_access on: a policy-covered group member should reach the node (ok=%v err=%v)", ok, err)
	}

	// A client NOT in the policy still gets nothing, even with node_access on.
	outsider := &models.Client{Name: "outsider", PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, outsider); err != nil {
		t.Fatal(err)
	}
	if ok, _ := repo.HasInstanceAccess(ctx, outsider.ID, inst.ID); ok {
		t.Fatal("node_access on: a client NOT in the policy must still be denied")
	}
}

func TestAdminKeys(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	if err := repo.AddAdminKey(ctx, "ssh-ed25519 ADMIN1"); err != nil {
		t.Fatal(err)
	}
	if err := repo.AddAdminKey(ctx, "ssh-ed25519 ADMIN2"); err != nil {
		t.Fatal(err)
	}
	// Duplicate insert should be ignored
	if err := repo.AddAdminKey(ctx, "ssh-ed25519 ADMIN1"); err != nil {
		t.Fatal(err)
	}

	keys, err := repo.ListAdminKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}

	if err := repo.RemoveAdminKey(ctx, "ssh-ed25519 ADMIN1"); err != nil {
		t.Fatal(err)
	}
	keys, _ = repo.ListAdminKeys(ctx)
	if len(keys) != 1 {
		t.Fatalf("expected 1 key after remove, got %d", len(keys))
	}
}

// TestRemoveProxmoxInstanceCleansUpGuests verifies that deleting a Proxmox
// instance also removes all of its guests and any access rules that reference
// those guests.
func TestRemoveProxmoxInstanceCleansUpGuests(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// Add two instances.
	inst1 := &models.ProxmoxInstance{
		Name: "inst-a", APIURL: "https://inst-a.local:8006",
		APITokenID: "user@pam!t1", APITokenSecret: "s1",
	}
	inst2 := &models.ProxmoxInstance{
		Name: "inst-b", APIURL: "https://inst-b.local:8006",
		APITokenID: "user@pam!t2", APITokenSecret: "s2",
	}
	if err := repo.AddProxmoxInstance(ctx, inst1); err != nil {
		t.Fatal(err)
	}
	if err := repo.AddProxmoxInstance(ctx, inst2); err != nil {
		t.Fatal(err)
	}

	// Add a guest on each instance.
	g1 := &models.Guest{Type: models.GuestTypeVM, Name: "vm1", Status: models.StatusRunning, ProxmoxID: 100, InstanceID: inst1.ID}
	g2 := &models.Guest{Type: models.GuestTypeVM, Name: "vm2", Status: models.StatusRunning, ProxmoxID: 200, InstanceID: inst2.ID}
	if err := repo.UpsertGuest(ctx, g1); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertGuest(ctx, g2); err != nil {
		t.Fatal(err)
	}

	// Add a client and grant access to both guests.
	c := &models.Client{Name: testClientName, PublicKeys: []string{"key"}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{g1.ID, g2.ID}); err != nil {
		t.Fatal(err)
	}

	// Sanity: both guests visible and accessible.
	guests, err := repo.ListGuests(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(guests) != 2 {
		t.Fatalf("expected 2 guests before remove, got %d", len(guests))
	}
	ok, _ := repo.HasAccess(ctx, c.ID, g1.ID)
	if !ok {
		t.Fatal("expected access to g1 before remove")
	}

	// Remove inst1 — g1 and its access rule must disappear.
	if err := repo.RemoveProxmoxInstance(ctx, inst1.ID); err != nil {
		t.Fatal(err)
	}

	// Only g2 should remain.
	guests, err = repo.ListGuests(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(guests) != 1 {
		t.Fatalf("expected 1 guest after remove, got %d", len(guests))
	}
	if guests[0].ID != g2.ID {
		t.Fatalf("expected surviving guest to be g2 (id %d), got %d", g2.ID, guests[0].ID)
	}

	// Access rule for g1 must be gone.
	ok, err = repo.HasAccess(ctx, c.ID, g1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected no access to g1 after instance removed")
	}

	// Access rule for g2 must still hold.
	ok, err = repo.HasAccess(ctx, c.ID, g2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected access to g2 to be unaffected")
	}
}

// Compile-time interface check.
var _ Repository = (*sqlRepo)(nil)

func TestSettings(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	// An unset key is not an error: a fresh database legitimately has none,
	// and every caller wants the same empty fallback.
	got, err := repo.GetSetting(ctx, SettingPublicEndpoint)
	if err != nil {
		t.Fatalf("reading an unset setting: %v", err)
	}
	if got != "" {
		t.Errorf("unset setting = %q, want empty", got)
	}

	if err := repo.SetSetting(ctx, SettingPublicEndpoint, "proxpass.example.com"); err != nil {
		t.Fatal(err)
	}
	if got, err = repo.GetSetting(ctx, SettingPublicEndpoint); err != nil {
		t.Fatal(err)
	} else if got != "proxpass.example.com" {
		t.Errorf("setting = %q, want %q", got, "proxpass.example.com")
	}

	// Setting it again replaces rather than failing on the primary key, so a
	// deployment can change its endpoint by restarting.
	if err := repo.SetSetting(ctx, SettingPublicEndpoint, "new.example.com"); err != nil {
		t.Fatal(err)
	}
	if got, err = repo.GetSetting(ctx, SettingPublicEndpoint); err != nil {
		t.Fatal(err)
	} else if got != "new.example.com" {
		t.Errorf("setting after replace = %q, want %q", got, "new.example.com")
	}

	// Keys are independent.
	if err := repo.SetSetting(ctx, "other", "value"); err != nil {
		t.Fatal(err)
	}
	if got, err = repo.GetSetting(ctx, SettingPublicEndpoint); err != nil {
		t.Fatal(err)
	} else if got != "new.example.com" {
		t.Errorf("setting changed by an unrelated key: %q", got)
	}
}

// --- Session Tokens ---
//
// These run against whichever backend newTestRepo picks, so the statements
// are exercised on Postgres in CI as well as on SQLite. DELETE ... RETURNING
// and the INTEGER-rather-than-BOOLEAN column are exactly the kind of thing
// that works on one backend and not the other.

func TestSessionTokenRoundTrip(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()

	// Spelled out rather than using testClientName: the API-session round
	// trip below is otherwise structurally identical, and dupl is right
	// that two tests proving different things should not be the same text.
	want := &models.SessionIdentity{
		LoginName: "tobias", IdentityName: "alice", ClientID: 42,
	}
	if err := repo.MintSessionToken(ctx, "hash-client", want, now, now.Add(time.Minute)); err != nil {
		t.Fatalf("mint: %v", err)
	}

	got, err := repo.RedeemSessionToken(ctx, "hash-client", now)
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if got.LoginName != want.LoginName || got.IdentityName != want.IdentityName ||
		got.ClientID != want.ClientID || got.IsAdmin {
		t.Errorf("round trip changed the identity: got %+v, want %+v", got, want)
	}
}

func TestSessionTokenIsSingleUse(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()

	if err := repo.MintSessionToken(ctx, "hash",
		&models.SessionIdentity{LoginName: "u", IdentityName: "d"},
		now, now.Add(time.Minute)); err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := repo.RedeemSessionToken(ctx, "hash", now); err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if _, err := repo.RedeemSessionToken(ctx, "hash", now); !errors.Is(err, ErrNoSuchToken) {
		t.Fatalf("second redeem = %v, want ErrNoSuchToken", err)
	}
}

func TestRedeemingAnUnknownTokenIsNotAnError(t *testing.T) {
	repo := newTestRepo(t)

	_, err := repo.RedeemSessionToken(t.Context(), "never-minted", time.Now())
	if !errors.Is(err, ErrNoSuchToken) {
		t.Fatalf("got %v, want ErrNoSuchToken", err)
	}
}

// Minting sweeps expired rows, and the threshold is "now" -- not the new
// token's own expiry. Sweeping by the latter would delete every token due to
// expire before it, so two people logging in at once would lock each other
// out.
func TestMintingDoesNotSweepOtherLiveTokens(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()
	identity := &models.SessionIdentity{LoginName: "u", IdentityName: "d"}

	// An older token that is still valid.
	if err := repo.MintSessionToken(ctx, "first", identity, now, now.Add(30*time.Second)); err != nil {
		t.Fatalf("mint first: %v", err)
	}
	// A newer one that outlives it.
	if err := repo.MintSessionToken(ctx, "second", identity, now, now.Add(90*time.Second)); err != nil {
		t.Fatalf("mint second: %v", err)
	}

	if _, err := repo.RedeemSessionToken(ctx, "first", now); err != nil {
		t.Fatalf("the first token was swept by the second mint: %v", err)
	}
}

// An expired row must not survive forever just because nobody redeemed it.
func TestMintingSweepsExpiredTokens(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()
	identity := &models.SessionIdentity{LoginName: "u", IdentityName: "d"}

	if err := repo.MintSessionToken(ctx, "stale", identity, now, now.Add(time.Second)); err != nil {
		t.Fatalf("mint stale: %v", err)
	}
	later := now.Add(time.Minute)
	if err := repo.MintSessionToken(ctx, "fresh", identity, later, later.Add(time.Minute)); err != nil {
		t.Fatalf("mint fresh: %v", err)
	}

	var n int
	if err := repo.(*sqlRepo).queryRow(ctx,
		"SELECT COUNT(*) FROM session_tokens WHERE token_hash = ?", "stale").
		Scan(&n); err != nil {
		t.Fatalf("counting: %v", err)
	}
	if n != 0 {
		t.Errorf("the expired token was not swept: %d rows remain", n)
	}
}

// --- API Sessions ---

func TestAPISessionRoundTrip(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()

	want := &models.SessionIdentity{
		LoginName: "tobias", IdentityName: testClientName, ClientID: 42,
	}
	if err := repo.CreateAPISession(ctx, "hash", want, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := repo.LookupAPISession(ctx, "hash", now)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if got.LoginName != want.LoginName || got.IdentityName != want.IdentityName ||
		got.ClientID != want.ClientID || got.IsAdmin {
		t.Errorf("round trip changed the identity: got %+v, want %+v", got, want)
	}
}

// The whole reason this table exists: a session calls repeatedly, so a
// lookup must not consume the row the way RedeemSessionToken does.
func TestAPISessionLookupDoesNotConsume(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()

	if err := repo.CreateAPISession(ctx, "hash",
		&models.SessionIdentity{LoginName: "u", IdentityName: "d"},
		now, now.Add(time.Hour)); err != nil {
		t.Fatalf("create: %v", err)
	}
	for i := range 5 {
		if _, err := repo.LookupAPISession(ctx, "hash", now); err != nil {
			t.Fatalf("lookup %d: %v -- the credential was consumed", i+1, err)
		}
	}
}

func TestRevokeAPISession(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()

	if err := repo.CreateAPISession(ctx, "hash",
		&models.SessionIdentity{LoginName: "u", IdentityName: "d"},
		now, now.Add(time.Hour)); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := repo.RevokeAPISession(ctx, "hash"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := repo.LookupAPISession(ctx, "hash", now); !errors.Is(err, ErrNoSuchToken) {
		t.Fatalf("lookup after revoke = %v, want ErrNoSuchToken", err)
	}
}

// A session that died early has nothing to revoke and must not see an error.
func TestRevokeAPISessionIsIdempotent(t *testing.T) {
	repo := newTestRepo(t)

	if err := repo.RevokeAPISession(t.Context(), "never-created"); err != nil {
		t.Fatalf("revoking an absent session: %v", err)
	}
}

// Two sessions run at once routinely, so creating one must not sweep the
// other. Same "now" vs "expiresAt" threshold bug as MintSessionToken.
func TestCreatingAnAPISessionDoesNotSweepLiveOnes(t *testing.T) {
	repo := newTestRepo(t)
	ctx := t.Context()
	now := time.Now()
	identity := &models.SessionIdentity{LoginName: "u", IdentityName: "d"}

	if err := repo.CreateAPISession(ctx, "first", identity, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("create first: %v", err)
	}
	if err := repo.CreateAPISession(ctx, "second", identity, now, now.Add(4*time.Hour)); err != nil {
		t.Fatalf("create second: %v", err)
	}
	if _, err := repo.LookupAPISession(ctx, "first", now); err != nil {
		t.Fatalf("the first session was swept by the second: %v", err)
	}
}

// tokenKind lets the shared properties of the two token tables be stated
// once. They differ only in whether a lookup consumes the row, which is
// covered separately.
type tokenKind struct {
	name   string
	store  func(t *testing.T, repo Repository, hash string, id *models.SessionIdentity, now, exp time.Time)
	lookup func(t *testing.T, repo Repository, hash string, now time.Time) (*models.SessionIdentity, error)
}

// The two cases are structurally alike because the tables are: that is the
// point of the shared tests below. Collapsing them further would mean
// naming the methods indirectly, which hides which call is under test.
//
//nolint:dupl // two near-identical cases describing two near-identical tables
func tokenKinds() []tokenKind {
	return []tokenKind{
		{
			name: "session_tokens",
			store: func(t *testing.T, repo Repository, hash string, id *models.SessionIdentity, now, exp time.Time) {
				t.Helper()
				if err := repo.MintSessionToken(t.Context(), hash, id, now, exp); err != nil {
					t.Fatalf("mint: %v", err)
				}
			},
			lookup: func(t *testing.T, repo Repository, hash string, now time.Time) (*models.SessionIdentity, error) {
				t.Helper()
				return repo.RedeemSessionToken(t.Context(), hash, now)
			},
		},
		{
			name: "api_sessions",
			store: func(t *testing.T, repo Repository, hash string, id *models.SessionIdentity, now, exp time.Time) {
				t.Helper()
				if err := repo.CreateAPISession(t.Context(), hash, id, now, exp); err != nil {
					t.Fatalf("create: %v", err)
				}
			},
			lookup: func(t *testing.T, repo Repository, hash string, now time.Time) (*models.SessionIdentity, error) {
				t.Helper()
				return repo.LookupAPISession(t.Context(), hash, now)
			},
		},
	}
}

// bool has to survive a column that is INTEGER on both backends.
func TestTokensKeepTheAdminFlag(t *testing.T) {
	for _, kind := range tokenKinds() {
		t.Run(kind.name, func(t *testing.T) {
			repo := newTestRepo(t)
			now := time.Now()
			kind.store(t, repo, "hash",
				&models.SessionIdentity{LoginName: "u", IdentityName: testActor, IsAdmin: true},
				now, now.Add(time.Hour))

			got, err := kind.lookup(t, repo, "hash", now)
			if err != nil {
				t.Fatalf("lookup: %v", err)
			}
			if !got.IsAdmin {
				t.Errorf("is_admin did not survive the round trip: %+v", got)
			}
		})
	}
}

func TestTokensExpire(t *testing.T) {
	for _, kind := range tokenKinds() {
		t.Run(kind.name, func(t *testing.T) {
			repo := newTestRepo(t)
			now := time.Now()
			kind.store(t, repo, "hash",
				&models.SessionIdentity{LoginName: "u", IdentityName: "d"},
				now, now.Add(time.Second))

			if _, err := kind.lookup(t, repo, "hash", now.Add(2*time.Second)); !errors.Is(err, ErrNoSuchToken) {
				t.Fatalf("expired lookup = %v, want ErrNoSuchToken", err)
			}
		})
	}
}

// TestUpsertGuestWithADifferentIdentityDoesNotInheritGrants covers a vmid
// that is reused by a different guest: the grants belong to the old guest.
func TestUpsertGuestWithADifferentIdentityDoesNotInheritGrants(t *testing.T) {
	repo := newTestRepo(t)
	ctx := context.Background()

	old := &models.Guest{
		Type: models.GuestTypeCT, Name: "web", Status: models.StatusRunning,
		ProxmoxID: 100, InstanceID: 1, IdentityFingerprint: "uid:aaa",
	}
	if err := repo.UpsertGuest(ctx, old); err != nil {
		t.Fatal(err)
	}
	c := &models.Client{Name: testClientName, PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{old.ID}); err != nil {
		t.Fatal(err)
	}

	renamed := &models.Guest{
		Type: models.GuestTypeCT, Name: "web-renamed", Status: models.StatusRunning,
		ProxmoxID: 100, InstanceID: 1, IdentityFingerprint: "uid:aaa",
	}
	if err := repo.UpsertGuest(ctx, renamed); err != nil {
		t.Fatal(err)
	}
	if renamed.ID != old.ID {
		t.Fatalf("a rename changed the row: %d vs %d", renamed.ID, old.ID)
	}

	fresh := &models.Guest{
		Type: models.GuestTypeCT, Name: "other", Status: models.StatusRunning,
		ProxmoxID: 100, InstanceID: 1, IdentityFingerprint: "uid:bbb",
	}
	if err := repo.UpsertGuest(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if fresh.ID == old.ID {
		t.Fatal("a guest with a different identity reused the old row id")
	}
	if ok, err := repo.HasAccess(ctx, c.ID, fresh.ID); err != nil || ok {
		t.Fatalf("new guest inherited the grant: %v, %v", ok, err)
	}
}
