-- +goose Up

-- Keep a guest's grants across downtime, and stop them following a vmid to a
-- different guest. See the SQLite migration of the same name for what each
-- column means; the reasoning is identical and is not repeated here.
ALTER TABLE guests ADD COLUMN missing_since BIGINT NOT NULL DEFAULT 0;
ALTER TABLE guests ADD COLUMN last_seen_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE guests ADD COLUMN identity_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE guests ADD COLUMN superseded BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE guests ADD COLUMN needs_review BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down

ALTER TABLE guests DROP COLUMN needs_review;
ALTER TABLE guests DROP COLUMN superseded;
ALTER TABLE guests DROP COLUMN identity_fingerprint;
ALTER TABLE guests DROP COLUMN last_seen_at;
ALTER TABLE guests DROP COLUMN missing_since;
