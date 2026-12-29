package cli

import (
	"bytes"
	"context"
	"testing"

	"proxpass/internal/db"
	"proxpass/internal/models"
	"proxpass/internal/proxmox"

	ucli "github.com/urfave/cli/v3"
)

// fakeDiscoverer reports the same guests on every pass.
type fakeDiscoverer struct{ guests []*models.Guest }

func (f fakeDiscoverer) DiscoverGuests(context.Context) ([]*models.Guest, error) {
	out := make([]*models.Guest, 0, len(f.guests))
	for _, g := range f.guests {
		c := *g
		out = append(out, &c)
	}
	return out, nil
}

// runDiscover runs `discover' with the given guests reported by Proxmox.
func runDiscover(t *testing.T, repo db.Repository, seen []*models.Guest, args ...string) error {
	t.Helper()
	var out bytes.Buffer
	deps := &Deps{
		Repo: repo, Out: &out, ErrOut: &out,
		Discoverer: func(*models.ProxmoxInstance) proxmox.GuestDiscoverer {
			return fakeDiscoverer{guests: seen}
		},
	}
	cmd := &ucli.Command{Commands: []*ucli.Command{discoverCmd(deps)}}
	return cmd.Run(t.Context(), append([]string{testBinary, "discover"}, args...))
}

// webGuestName is the name the guest tests in this package give their guest.
const webGuestName = "web"

func guestCount(t *testing.T, repo db.Repository) int {
	t.Helper()
	guests, err := repo.ListGuests(t.Context())
	if err != nil {
		t.Fatalf("list guests: %v", err)
	}
	return len(guests)
}

// `discover' respects --guest-retention, and otherwise the value `serve' stored:
// a guest that stopped is kept with the default, and deleted at once with 0.
func TestDiscoverHonoursGuestRetention(t *testing.T) {
	running := &models.Guest{
		Type: models.GuestTypeCT, Name: webGuestName, Status: models.StatusRunning, ProxmoxID: 100,
	}
	stopped := *running
	stopped.Status = models.StatusStopped

	t.Run("default keeps a stopped guest", func(t *testing.T) {
		repo, _ := newInstanceAccessRepo(t)
		if err := runDiscover(t, repo, []*models.Guest{running}); err != nil {
			t.Fatalf("discover: %v", err)
		}
		if err := runDiscover(t, repo, []*models.Guest{&stopped}); err != nil {
			t.Fatalf("discover: %v", err)
		}
		if n := guestCount(t, repo); n != 1 {
			t.Fatalf("guests = %d, want the stopped guest kept", n)
		}
	})

	t.Run("flag 0 deletes at once", func(t *testing.T) {
		repo, _ := newInstanceAccessRepo(t)
		if err := runDiscover(t, repo, []*models.Guest{running}); err != nil {
			t.Fatalf("discover: %v", err)
		}
		if err := runDiscover(t, repo, []*models.Guest{&stopped}, "--guest-retention", "0"); err != nil {
			t.Fatalf("discover: %v", err)
		}
		if n := guestCount(t, repo); n != 0 {
			t.Fatalf("guests = %d, want 0 with --guest-retention 0", n)
		}
	})

	t.Run("stored serve value applies without the flag", func(t *testing.T) {
		repo, _ := newInstanceAccessRepo(t)
		if err := repo.SetSetting(t.Context(), db.SettingGuestRetention, "0s"); err != nil {
			t.Fatalf("set setting: %v", err)
		}
		if err := runDiscover(t, repo, []*models.Guest{running}); err != nil {
			t.Fatalf("discover: %v", err)
		}
		if err := runDiscover(t, repo, []*models.Guest{&stopped}); err != nil {
			t.Fatalf("discover: %v", err)
		}
		if n := guestCount(t, repo); n != 0 {
			t.Fatalf("guests = %d, want 0 from the stored retention", n)
		}
	})

	t.Run("invalid values are refused", func(t *testing.T) {
		repo, _ := newInstanceAccessRepo(t)
		if err := repo.SetSetting(t.Context(), db.SettingGuestRetention, "soon"); err != nil {
			t.Fatalf("set setting: %v", err)
		}
		if err := runDiscover(t, repo, nil); err == nil {
			t.Error("a malformed stored retention was accepted")
		}
		if err := runDiscover(t, repo, nil, "--guest-retention", "-1h"); err == nil {
			t.Error("a negative --guest-retention was accepted")
		}
	})
}
