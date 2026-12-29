package cli

import (
	"strings"
	"testing"

	"proxpass/internal/models"
)

// `guest confirm' clears needs_review on the guest it resolves, by VMID, and
// reports it. A guest that does not exist is an error, not a silent no-op.
func TestGuestConfirmClearsNeedsReview(t *testing.T) {
	repo, inst := newInstanceAccessRepo(t)
	g := &models.Guest{
		Type: models.GuestTypeCT, Name: webGuestName, Status: models.StatusRunning,
		ProxmoxID: 100, InstanceID: inst.ID,
	}
	if err := repo.UpsertDiscoveredGuest(t.Context(), g); err != nil {
		t.Fatalf("seed guest: %v", err)
	}
	if !g.NeedsReview {
		t.Fatalf("seeded guest = %+v, want needs_review", g)
	}

	out, err := runCLI(t, repo, "guest", "confirm", "ct100@"+testNode)
	if err != nil {
		t.Fatalf("guest confirm: %v (output %q)", err, out)
	}
	if !strings.Contains(out, "Confirmed ct100") {
		t.Errorf("output = %q, want it to report the confirmed guest", out)
	}
	got, err := repo.GetGuestByID(t.Context(), g.ID)
	if err != nil {
		t.Fatalf("get guest: %v", err)
	}
	if got.NeedsReview || !got.Connectable() {
		t.Errorf("guest after confirm = %+v, want connectable", got)
	}

	if _, err := runCLI(t, repo, "guest", "confirm", "999"); err == nil {
		t.Error("confirming an unknown guest succeeded, want an error")
	}
	if _, err := runCLI(t, repo, "guest", "confirm"); err == nil {
		t.Error("confirm without an identifier succeeded, want a usage error")
	}
}
