-- +goose Up

-- Keep a guest's grants across downtime, and stop them following a vmid to a
-- different guest.
--
-- missing_since   unix time discovery first saw the guest stopped or absent;
--                 0 while it is running. A missing guest keeps its grants but
--                 is never connectable. Pruned only after the retention window.
-- last_seen_at    unix time discovery last saw the guest running.
-- identity_fingerprint
--                 which guest holds the vmid (from the Proxmox config meta),
--                 '' when unknown. A rename does not change it.
-- superseded      the vmid now belongs to a DIFFERENT guest. The row keeps its
--                 grants so the new guest cannot inherit them.
-- needs_review    the identity could not be established, so the guest has no
--                 access until an administrator confirms it.
--
-- Epoch integers rather than TIMESTAMP, like the rest of the schema, so one
-- scan path serves both backends.
ALTER TABLE guests ADD COLUMN missing_since INTEGER NOT NULL DEFAULT 0;
ALTER TABLE guests ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE guests ADD COLUMN identity_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE guests ADD COLUMN superseded INTEGER NOT NULL DEFAULT 0;
ALTER TABLE guests ADD COLUMN needs_review INTEGER NOT NULL DEFAULT 0;

-- +goose Down

ALTER TABLE guests DROP COLUMN needs_review;
ALTER TABLE guests DROP COLUMN superseded;
ALTER TABLE guests DROP COLUMN identity_fingerprint;
ALTER TABLE guests DROP COLUMN last_seen_at;
ALTER TABLE guests DROP COLUMN missing_since;
