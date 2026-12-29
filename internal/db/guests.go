package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"proxpass/internal/models"
)

// --- Guests ---

// guestColumns is the column list every guest read selects, in the order
// scanGuest expects.
const guestColumns = `id, type, name, status, proxmox_id, instance_id, unprivileged,
	identity_fingerprint, missing_since, last_seen_at, superseded, needs_review`

type rowScanner interface{ Scan(dest ...any) error }

func scanGuest(row rowScanner) (*models.Guest, error) {
	g := &models.Guest{}
	err := row.Scan(&g.ID, &g.Type, &g.Name, &g.Status, &g.ProxmoxID, &g.InstanceID, &g.Unprivileged,
		&g.IdentityFingerprint, &g.MissingSince, &g.LastSeenAt, &g.Superseded, &g.NeedsReview)
	if err != nil {
		return nil, err
	}
	return g, nil
}

// UpsertGuest records a guest that discovery saw running.
//
// The row a guest's access rules bind to is keyed by (vmid, instance), but a
// vmid is reused: destroy a guest, create another, and the number is the same.
// Reusing the row would hand the new guest the old one's grants, so the
// identity fingerprint decides whether this is the same guest:
//
//   - both fingerprints known: equal means the same guest (a rename changes
//     nothing); different means a new guest. The old row is marked superseded
//     and keeps its grants, and a fresh row with none is inserted.
//   - the row has none (it predates fingerprints, or none was available):
//     assumed the same, and a newly learnt fingerprint is adopted.
//   - the row has one but the guest reports none (the config could not be
//     read this time): assumed the same, and the stored one is kept.
//
// needs_review is set only on the discovery path (UpsertDiscoveredGuest), for
// a brand-new row with no fingerprint.
func (r *sqlRepo) UpsertGuest(ctx context.Context, guest *models.Guest) error {
	return r.upsertGuest(ctx, guest, false)
}

// UpsertDiscoveredGuest is UpsertGuest for a guest read from Proxmox. A
// brand-new row whose identity could not be read is flagged needs_review: with
// nothing to tell it from a re-created guest later, an administrator has to
// vouch for it before anyone can connect.
func (r *sqlRepo) UpsertDiscoveredGuest(ctx context.Context, guest *models.Guest) error {
	return r.upsertGuest(ctx, guest, true)
}

func (r *sqlRepo) upsertGuest(ctx context.Context, guest *models.Guest, discovered bool) error {
	now := time.Now().Unix()
	existing, err := scanGuest(r.queryRow(ctx,
		"SELECT "+guestColumns+" FROM guests WHERE proxmox_id = ? AND instance_id = ? AND superseded = ? ORDER BY id DESC LIMIT 1",
		guest.ProxmoxID, guest.InstanceID, false))
	if errors.Is(err, sql.ErrNoRows) {
		return r.insertGuest(ctx, guest, now, discovered && guest.IdentityFingerprint == "")
	}
	if err != nil {
		return err
	}

	switch {
	case existing.IdentityFingerprint != "" && guest.IdentityFingerprint != "" &&
		existing.IdentityFingerprint != guest.IdentityFingerprint:
		if err := r.supersedeGuest(ctx, existing.ID, now); err != nil {
			return err
		}
		return r.insertGuest(ctx, guest, now, false)
	}

	fp := existing.IdentityFingerprint
	if fp == "" {
		fp = guest.IdentityFingerprint
	}
	guest.ID = existing.ID
	guest.IdentityFingerprint = fp
	guest.NeedsReview = existing.NeedsReview
	guest.MissingSince = 0
	guest.LastSeenAt = now
	_, err = r.exec(ctx,
		`UPDATE guests SET type=?, name=?, status=?, unprivileged=?,
		 identity_fingerprint=?, missing_since=0, last_seen_at=? WHERE id=?`,
		guest.Type, guest.Name, guest.Status, guest.Unprivileged, fp, now, guest.ID)
	return err
}

func (r *sqlRepo) insertGuest(ctx context.Context, guest *models.Guest, now int64, needsReview bool) error {
	err := r.queryRow(ctx,
		`INSERT INTO guests (type, name, status, proxmox_id, instance_id, unprivileged,
		                     identity_fingerprint, missing_since, last_seen_at, superseded, needs_review)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?) RETURNING id`,
		guest.Type, guest.Name, guest.Status, guest.ProxmoxID, guest.InstanceID, guest.Unprivileged,
		guest.IdentityFingerprint, now, false, needsReview,
	).Scan(&guest.ID)
	guest.MissingSince = 0
	guest.LastSeenAt = now
	guest.Superseded = false
	guest.NeedsReview = needsReview
	return err
}

// supersedeGuest retires a row whose vmid now belongs to another guest. Its
// grants stay with it, and it starts the retention clock.
func (r *sqlRepo) supersedeGuest(ctx context.Context, id, now int64) error {
	_, err := r.exec(ctx,
		`UPDATE guests SET superseded = ?,
		 missing_since = CASE WHEN missing_since = 0 THEN ? ELSE missing_since END WHERE id = ?`,
		true, now, id)
	return err
}

func (r *sqlRepo) ListGuests(ctx context.Context) ([]*models.Guest, error) {
	rows, err := r.query(ctx, "SELECT "+guestColumns+" FROM guests")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var list []*models.Guest
	for rows.Next() {
		g, err := scanGuest(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, g)
	}
	return list, rows.Err()
}

func (r *sqlRepo) GetGuestByID(ctx context.Context, id int64) (*models.Guest, error) {
	return scanGuest(r.queryRow(ctx, "SELECT "+guestColumns+" FROM guests WHERE id = ?", id))
}

// ReconcileGuests applies what a discovery pass saw to the instance's guests
// that it did NOT just upsert as running, and prunes the expired ones.
//
// A guest that is stopped or absent is not deleted: it is marked missing
// (missing_since) and keeps its access rules, so a reboot window or a month of
// maintenance does not cost every client its grants. It is just not
// connectable while missing (see HasAccess). Deleting at once was the original
// behavior, and meant any poll that caught a guest mid-reboot destroyed its
// grants.
//
// Pruning deletes the row together with its access rules (guests.id is
// AUTOINCREMENT but access_rules.guest_id has no foreign key, so a stale rule
// would otherwise grant access to whatever later occupied the row). It happens
// only once the guest has been missing for longer than retention. Superseded
// rows are history and go by the same rule.
//
// A retention of zero keeps the original behavior: every guest not running in
// this pass is deleted at once.
func (r *sqlRepo) ReconcileGuests(
	ctx context.Context, instanceID int64, seen []SeenGuest, retention time.Duration, now time.Time,
) (int, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	bySeen := make(map[int]SeenGuest, len(seen))
	for _, sg := range seen {
		bySeen[sg.ProxmoxID] = sg
	}

	// Collect first and write afterwards: a driver need not allow statements
	// while a result set is open on the same transaction.
	type row struct {
		id, missingSince int64
		vmid             int
		fingerprint      string
		superseded       bool
	}
	rows, err := tx.QueryContext(ctx, r.d.rebind(
		"SELECT id, proxmox_id, identity_fingerprint, missing_since, superseded FROM guests WHERE instance_id = ?"), instanceID)
	if err != nil {
		return 0, fmt.Errorf("select guests: %w", err)
	}
	var all []row
	for rows.Next() {
		var g row
		if err := rows.Scan(&g.id, &g.vmid, &g.fingerprint, &g.missingSince, &g.superseded); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("scan guest: %w", err)
		}
		all = append(all, g)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("iterate guests: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close rows: %w", err)
	}

	pruned := 0
	for _, g := range all {
		sg, present := bySeen[g.vmid]
		if !g.superseded && present && sg.Running {
			continue // upserted just now
		}
		missingSince := g.missingSince
		if missingSince == 0 {
			missingSince = now.Unix()
			if _, err := tx.ExecContext(ctx,
				r.d.rebind("UPDATE guests SET missing_since = ? WHERE id = ?"), missingSince, g.id); err != nil {
				return 0, fmt.Errorf("mark guest %d missing: %w", g.id, err)
			}
		}
			if !g.superseded {
				if _, err := tx.ExecContext(ctx,
					r.d.rebind("UPDATE guests SET status = ? WHERE id = ?"), models.StatusStopped, g.id); err != nil {
					return 0, fmt.Errorf("mark guest %d stopped: %w", g.id, err)
				}
			}

			// retention 0 keeps the original behavior: drop whatever is not
			// running, at once.
			if retention > 0 && missingSince >= now.Add(-retention).Unix() {
				continue
			}
		if _, err := tx.ExecContext(ctx, r.d.rebind("DELETE FROM access_rules WHERE guest_id = ?"), g.id); err != nil {
			return 0, fmt.Errorf("delete access rules for guest %d: %w", g.id, err)
		}
		if _, err := tx.ExecContext(ctx, r.d.rebind("DELETE FROM guests WHERE id = ?"), g.id); err != nil {
			return 0, fmt.Errorf("delete guest %d: %w", g.id, err)
		}
		pruned++
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return pruned, nil
}

// ConfirmGuest clears needs_review on a guest, so its grants (if any) take
// effect.
func (r *sqlRepo) ConfirmGuest(ctx context.Context, id int64) error {
	res, err := r.exec(ctx, "UPDATE guests SET needs_review = ? WHERE id = ?", false, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RebindGuestAccess moves the access rules of guest row from onto guest row
// to. See Repository.RebindGuestAccess.
func (r *sqlRepo) RebindGuestAccess(ctx context.Context, from, to int64) error {
	if from == to {
		return fmt.Errorf("cannot re-bind a guest's grants onto itself")
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Drop what the target already has so a rule present on both does not
	// collide with the UNIQUE(type, subject_id, guest_id) key.
	if _, err := tx.ExecContext(ctx, r.d.rebind(
		`DELETE FROM access_rules WHERE guest_id = ? AND EXISTS (
		   SELECT 1 FROM access_rules o WHERE o.guest_id = ?
		   AND o.type = access_rules.type AND o.subject_id = access_rules.subject_id)`),
		from, to); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		r.d.rebind("UPDATE access_rules SET guest_id = ? WHERE guest_id = ?"), to, from); err != nil {
		return err
	}
	return tx.Commit()
}
