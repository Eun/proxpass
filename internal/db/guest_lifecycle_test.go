package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"proxpass/internal/models"
)

func lifecycleSetup(t *testing.T) (Repository, *models.Client) {
	t.Helper()
	repo := newTestRepo(t)
	c := &models.Client{Name: "eve", PublicKeys: []string{testKey}, GroupIDs: []int64{}}
	if err := repo.AddClient(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return repo, c
}

func lifecycleGuest(t *testing.T, repo Repository, vmid int, fp string) *models.Guest {
	t.Helper()
	g := &models.Guest{
		Type: models.GuestTypeCT, Name: "g", Status: models.StatusRunning,
		ProxmoxID: vmid, InstanceID: 1, IdentityFingerprint: fp,
	}
	if err := repo.UpsertGuest(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	return g
}

func mustAccess(t *testing.T, repo Repository, cid, gid int64, want bool, msg string) {
	t.Helper()
	got, err := repo.HasAccess(context.Background(), cid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%s: HasAccess = %v, want %v", msg, got, want)
	}
}

func TestReconcileKeepsGrantsWhileMissing(t *testing.T) {
	repo, c := lifecycleSetup(t)
	ctx := context.Background()
	g := lifecycleGuest(t, repo, 100, "uid:a")
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{g.ID}); err != nil {
		t.Fatal(err)
	}
	mustAccess(t, repo, c.ID, g.ID, true, "running")

	now := time.Now()
	n, err := repo.ReconcileGuests(ctx, 1, nil, 24*time.Hour, now)
	if err != nil || n != 0 {
		t.Fatalf("reconcile: n=%d err=%v", n, err)
	}
	got, err := repo.GetGuestByID(ctx, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MissingSince == 0 || got.Status != models.StatusStopped {
		t.Fatalf("want missing+stopped, got %+v", got)
	}
	mustAccess(t, repo, c.ID, g.ID, false, "missing guest")

	// Back again: connectable and the grant is still there.
	g2 := lifecycleGuest(t, repo, 100, "uid:a")
	if g2.ID != g.ID {
		t.Fatalf("same identity must reuse the row: %d vs %d", g2.ID, g.ID)
	}
	mustAccess(t, repo, c.ID, g.ID, true, "returned")

	// MissingSince is set once, not refreshed on later passes.
	if _, err := repo.ReconcileGuests(ctx, 1, nil, 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	first, _ := repo.GetGuestByID(ctx, g.ID)
	if _, err := repo.ReconcileGuests(ctx, 1, nil, 24*time.Hour, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	second, _ := repo.GetGuestByID(ctx, g.ID)
	if first.MissingSince != second.MissingSince {
		t.Fatalf("missing_since moved: %d -> %d", first.MissingSince, second.MissingSince)
	}
}

func TestReconcileRetention(t *testing.T) {
	repo, c := lifecycleSetup(t)
	ctx := context.Background()
	g := lifecycleGuest(t, repo, 100, "uid:a")
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{g.ID}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := repo.ReconcileGuests(ctx, 1, nil, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	// Inside the window: kept.
	if n, _ := repo.ReconcileGuests(ctx, 1, nil, time.Hour, now.Add(30*time.Minute)); n != 0 {
		t.Fatalf("deleted inside retention: %d", n)
	}
	// Past it: gone, along with its rules.
	n, err := repo.ReconcileGuests(ctx, 1, nil, time.Hour, now.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("want 1 deleted, got %d err=%v", n, err)
	}
	if _, err := repo.GetGuestByID(ctx, g.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("guest still there: %v", err)
	}
	rules, err := repo.ListAccessRules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 {
		t.Fatalf("access rules survived deletion: %+v", rules)
	}
}

func TestReconcileZeroRetentionHardDeletes(t *testing.T) {
	repo, c := lifecycleSetup(t)
	ctx := context.Background()
	g := lifecycleGuest(t, repo, 100, "uid:a")
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{g.ID}); err != nil {
		t.Fatal(err)
	}
	n, err := repo.ReconcileGuests(ctx, 1, nil, 0, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("want 1 deleted, got %d err=%v", n, err)
	}
	rules, _ := repo.ListAccessRules(ctx, nil)
	if len(rules) != 0 {
		t.Fatalf("rules survived: %+v", rules)
	}
}

func TestVMIDReuseDoesNotInheritGrants(t *testing.T) {
	repo, c := lifecycleSetup(t)
	ctx := context.Background()
	old := lifecycleGuest(t, repo, 100, "uid:old")
	if err := repo.GrantClientAccess(ctx, c.ID, []int64{old.ID}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{AuthorizedClientIDs: []int64{c.ID}}); err != nil {
		t.Fatal(err)
	}

	fresh := lifecycleGuest(t, repo, 100, "uid:new")
	if fresh.ID == old.ID {
		t.Fatal("a different identity must get a new row")
	}
	// Neither is connectable: old is superseded, new is... not, but check
	// the grant did not follow the vmid.
	oldRow, _ := repo.GetGuestByID(ctx, old.ID)
	if !oldRow.Superseded || oldRow.MissingSince == 0 {
		t.Fatalf("old row not superseded+missing: %+v", oldRow)
	}
	mustAccess(t, repo, c.ID, old.ID, false, "superseded, even with default policy")
	rules, _ := repo.ListAccessRules(ctx, nil)
	for _, r := range rules {
		if r.GuestID == fresh.ID {
			t.Fatalf("new guest inherited a grant: %+v", r)
		}
	}

	// An administrator can carry the grant over deliberately.
	if err := repo.RebindGuestAccess(ctx, old.ID, fresh.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{}); err != nil {
		t.Fatal(err)
	}
	mustAccess(t, repo, c.ID, fresh.ID, true, "after rebind")
}

func TestDiscoveredGuestNeedsReviewUntilConfirmed(t *testing.T) {
	repo, c := lifecycleSetup(t)
	ctx := context.Background()
	g := &models.Guest{Type: models.GuestTypeCT, Name: "x", Status: models.StatusRunning, ProxmoxID: 7, InstanceID: 1}
	if err := repo.UpsertDiscoveredGuest(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetDefaultPolicy(ctx, &models.DefaultAccessPolicy{AuthorizedClientIDs: []int64{c.ID}}); err != nil {
		t.Fatal(err)
	}
	got, _ := repo.GetGuestByID(ctx, g.ID)
	if !got.NeedsReview || got.Connectable() {
		t.Fatalf("want needs_review: %+v", got)
	}
	mustAccess(t, repo, c.ID, g.ID, false, "needs review, default policy")

	if err := repo.ConfirmGuest(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	mustAccess(t, repo, c.ID, g.ID, true, "confirmed")
	if err := repo.ConfirmGuest(ctx, 9999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("want ErrNoRows, got %v", err)
	}

	// A guest that has a fingerprint is not flagged.
	h := &models.Guest{
		Type: models.GuestTypeCT, Name: "y", Status: models.StatusRunning,
		ProxmoxID: 8, InstanceID: 1, IdentityFingerprint: "uid:y",
	}
	if err := repo.UpsertDiscoveredGuest(ctx, h); err != nil {
		t.Fatal(err)
	}
	got, _ = repo.GetGuestByID(ctx, h.ID)
	if got.NeedsReview {
		t.Fatalf("fingerprinted guest flagged: %+v", got)
	}
}
