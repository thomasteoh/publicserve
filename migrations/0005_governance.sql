-- Phase 7: key versions, audit retention with checkpoints, version retention,
-- org deletion.

-- The instance's current master key version. Rotation increments it.
CREATE TABLE instance (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    key_version  INTEGER NOT NULL
);
INSERT INTO instance (id, key_version) VALUES (1, 1);

-- Audit and token keys from earlier master key versions, wrapped under the
-- current master key, so old audit events and tokens stay verifiable after a
-- rotation. Rewrapped on every rotation.
CREATE TABLE retired_keys (
    version            INTEGER PRIMARY KEY,
    audit_key_wrapped  BLOB NOT NULL,
    token_key_wrapped  BLOB NOT NULL
);

-- Audit rows can only be deleted by the retention job, which sets this flag
-- inside its own transaction after writing a signed checkpoint.
CREATE TABLE audit_guard (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    purging   INTEGER NOT NULL DEFAULT 0
);
INSERT INTO audit_guard (id, purging) VALUES (1, 0);

DROP TRIGGER audit_no_delete;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
WHEN (SELECT purging FROM audit_guard WHERE id = 1) = 0
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

-- Days of audit history to keep; 0 keeps everything.
ALTER TABLE org_settings ADD COLUMN audit_retention_days INTEGER NOT NULL DEFAULT 730;

-- Secrets are MACed under the key version current when they were made.
ALTER TABLE api_tokens ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE share_links ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1;

-- Per-space version retention. NULL means keep.
ALTER TABLE spaces ADD COLUMN keep_versions INTEGER;
ALTER TABLE spaces ADD COLUMN keep_days INTEGER;

-- Set when a platform admin schedules deletion; the org is deleted after it.
ALTER TABLE orgs ADD COLUMN delete_after INTEGER;

-- Daily email to org admins with the audit chain's latest fingerprint.
ALTER TABLE org_settings ADD COLUMN daily_digest INTEGER NOT NULL DEFAULT 1;
