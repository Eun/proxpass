package proxmox

import (
	"context"
	"fmt"
	"time"

	"proxpass/internal/db"
	"proxpass/internal/models"
)

// StoreGuests writes the result of a discovery pass for one instance and
// prunes whatever it did not report.
//
// It is the single place that decides what ends up in the guest list, because
// having more than one made them disagree: the background discovery loop
// skipped stopped guests and pruned stale rows, while "proxpass discover" and
// "instance add" upserted every guest and never pruned. A guest stopped after
// an "instance add" therefore stayed in the picker forever and failed at
// connect time.
//
// Only running guests are upserted: pct enter and qm terminal both need a
// running guest. A stopped or absent one is not deleted but marked missing,
// keeping its grants for retention (see db.Repository.ReconcileGuests);
// while missing it is not connectable.
//
// Marking missing is safe because DiscoverGuests is all-or-nothing — the
// caller must not call this with a partial list, or the absent guests are
// marked missing (and, once retention passes, deleted).
func StoreGuests(
	ctx context.Context,
	repo db.Repository,
	inst *models.ProxmoxInstance,
	guests []*models.Guest,
	retention time.Duration,
) (stored, removed int, err error) {
	seen := make([]db.SeenGuest, 0, len(guests))

	var firstErr error
	for _, g := range guests {
		if err := ctx.Err(); err != nil {
			return stored, 0, err
		}
		seen = append(seen, db.SeenGuest{
			ProxmoxID: g.ProxmoxID, Running: g.Status == models.StatusRunning,
			Fingerprint: g.IdentityFingerprint,
		})
		if g.Status != models.StatusRunning {
			continue
		}
		g.InstanceID = inst.ID
		if err := repo.UpsertDiscoveredGuest(ctx, g); err != nil {
			// Keep going, but treat the guest as running: a transient
			// write error must not mark a running guest missing.
			if firstErr == nil {
				firstErr = fmt.Errorf("upsert guest %s (proxmox_id=%d): %w",
					g.Name, g.ProxmoxID, err)
			}
			continue
		}
		stored++
	}

	removed, err = repo.ReconcileGuests(ctx, inst.ID, seen, retention, time.Now())
	if err != nil {
		return stored, 0, fmt.Errorf("reconcile guests on %s: %w", inst.Name, err)
	}
	return stored, removed, firstErr
}
