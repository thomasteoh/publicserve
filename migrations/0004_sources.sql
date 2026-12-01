-- Phase 6: pull sources. Reports imported from S3 or Azure prefixes.

CREATE TABLE sources (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    space_id       TEXT NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('s3', 'azure')),
    bucket         TEXT NOT NULL,           -- S3 bucket or Azure container
    prefix         TEXT NOT NULL DEFAULT '',
    region         TEXT,                    -- S3 only
    account        TEXT,                    -- Azure only
    endpoint       TEXT,                    -- only from PUBLICSERVE_SOURCE_ENDPOINTS
    credential_ct  BLOB NOT NULL,           -- sealed with the org data key, AAD = source id
    layout         TEXT NOT NULL CHECK (layout IN ('folder_per_report', 'file_per_report')),
    auto_promote   INTEGER NOT NULL DEFAULT 0,
    schedule       TEXT NOT NULL DEFAULT 'manual' CHECK (schedule IN ('manual', 'hourly', 'daily')),
    next_sync_at   INTEGER,
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    disabled_at    INTEGER,
    UNIQUE (org_id, name)
);

CREATE TABLE source_items (
    source_id       TEXT NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    item_key        TEXT NOT NULL,          -- folder or file name under the prefix
    report_id       TEXT,
    manifest_hash   TEXT NOT NULL,          -- over sorted path, size, etag
    last_version    TEXT,
    last_synced_at  INTEGER NOT NULL,
    PRIMARY KEY (source_id, item_key)
);

CREATE TABLE sync_runs (
    id            TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    org_id        TEXT NOT NULL,
    trigger       TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule', 'api')),
    triggered_by  TEXT,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER,
    seen          INTEGER NOT NULL DEFAULT 0,
    published     INTEGER NOT NULL DEFAULT 0,
    unchanged     INTEGER NOT NULL DEFAULT 0,
    failed        INTEGER NOT NULL DEFAULT 0,
    error         TEXT,
    items_log     TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX sync_runs_source ON sync_runs (source_id, started_at);
CREATE INDEX sync_runs_open ON sync_runs (org_id, finished_at);

-- Tokens either publish reports or trigger source syncs, never both.
ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'publish' CHECK (scope IN ('publish', 'sync'));
