-- PublicServe schema. Times are unix seconds unless the column says _ms.

CREATE TABLE users (
    id                TEXT PRIMARY KEY,
    email             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name      TEXT,
    is_platform_admin INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL CHECK (status IN ('invited', 'active', 'disabled')),
    created_at        INTEGER NOT NULL,
    last_login_at     INTEGER
);

CREATE TABLE login_tokens (
    id              TEXT PRIMARY KEY,
    token_hash      BLOB NOT NULL UNIQUE,
    email           TEXT NOT NULL COLLATE NOCASE,
    browser_hash    BLOB,
    request_ip      TEXT,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    used_at         INTEGER
);
CREATE INDEX login_tokens_email ON login_tokens (email, used_at);

CREATE TABLE sessions (
    id            TEXT PRIMARY KEY,
    token_hash    BLOB NOT NULL UNIQUE,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token    TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    ip            TEXT,
    user_agent    TEXT,
    revoked_at    INTEGER
);
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE orgs (
    id           TEXT PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    name         TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    dek_wrapped  BLOB NOT NULL,
    key_version  INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    created_by   TEXT NOT NULL
);

CREATE TABLE org_members (
    org_id    TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    user_id   TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('admin', 'member', 'auditor')),
    added_at  INTEGER NOT NULL,
    added_by  TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX org_members_user ON org_members (user_id);

CREATE TABLE spaces (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    UNIQUE (org_id, slug)
);

CREATE TABLE space_members (
    space_id  TEXT NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    user_id   TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('manager', 'publisher', 'reader')),
    added_at  INTEGER NOT NULL,
    added_by  TEXT NOT NULL,
    PRIMARY KEY (space_id, user_id)
);
CREATE INDEX space_members_user ON space_members (user_id);

CREATE TABLE reports (
    id                  TEXT PRIMARY KEY,
    space_id            TEXT NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    org_id              TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    slug                TEXT NOT NULL,
    title               TEXT NOT NULL,
    current_version_id  TEXT,
    created_at          INTEGER NOT NULL,
    created_by          TEXT NOT NULL,
    archived_at         INTEGER,
    UNIQUE (space_id, slug)
);

CREATE TABLE versions (
    id           TEXT PRIMARY KEY,
    report_id    TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    org_id       TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    status       TEXT NOT NULL CHECK (status IN ('staging', 'committed')),
    entrypoint   TEXT NOT NULL,
    file_count   INTEGER NOT NULL,
    total_bytes  INTEGER NOT NULL,
    warnings     TEXT NOT NULL DEFAULT '[]',
    created_at   INTEGER NOT NULL,
    created_by   TEXT NOT NULL
);
CREATE INDEX versions_report ON versions (report_id, created_at);

CREATE TABLE version_files (
    version_id    TEXT NOT NULL REFERENCES versions (id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    storage_key   TEXT NOT NULL,
    size          INTEGER NOT NULL,
    sha256        TEXT NOT NULL,
    PRIMARY KEY (version_id, path)
);

CREATE TABLE api_tokens (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    space_id      TEXT NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    prefix        TEXT NOT NULL UNIQUE,
    secret_mac    BLOB NOT NULL,
    created_by    TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    revoked_at    INTEGER
);

-- Append-only, hash-chained. chain is the org id, or 'platform'.
CREATE TABLE audit_events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    id           TEXT NOT NULL UNIQUE,
    chain        TEXT NOT NULL,
    ts_ms        INTEGER NOT NULL,
    actor_type   TEXT NOT NULL,
    actor_id     TEXT,
    actor_label  TEXT,
    ip           TEXT,
    user_agent   TEXT,
    action       TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    target_type  TEXT,
    target_id    TEXT,
    detail       TEXT NOT NULL,
    key_version  INTEGER NOT NULL,
    prev_mac     BLOB,
    mac          BLOB NOT NULL
);
CREATE INDEX audit_chain ON audit_events (chain, seq);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
