-- Phase 4: sharing policy, per-report grants, share links, subscriptions, mail queue.

ALTER TABLE org_settings ADD COLUMN external_sharing INTEGER NOT NULL DEFAULT 0;
ALTER TABLE org_settings ADD COLUMN external_domains TEXT NOT NULL DEFAULT '';
ALTER TABLE org_settings ADD COLUMN share_links INTEGER NOT NULL DEFAULT 0;
ALTER TABLE org_settings ADD COLUMN link_max_days INTEGER NOT NULL DEFAULT 30;
ALTER TABLE org_settings ADD COLUMN link_passcode_required INTEGER NOT NULL DEFAULT 0;

CREATE TABLE report_grants (
    report_id   TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    granted_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER,
    PRIMARY KEY (report_id, user_id)
);
CREATE INDEX report_grants_user ON report_grants (user_id);

CREATE TABLE share_links (
    id             TEXT PRIMARY KEY,
    report_id      TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    org_id         TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    prefix         TEXT NOT NULL UNIQUE,
    secret_mac     BLOB NOT NULL,
    label          TEXT NOT NULL,
    version_id     TEXT,             -- pinned version, or NULL to follow current
    passcode_hash  TEXT,             -- argon2id PHC string
    max_views      INTEGER,
    views          INTEGER NOT NULL DEFAULT 0,
    expires_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    revoked_at     INTEGER
);
CREATE INDEX share_links_report ON share_links (report_id);

CREATE TABLE subscriptions (
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scope_type  TEXT NOT NULL CHECK (scope_type IN ('report', 'space')),
    scope_id    TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, scope_type, scope_id)
);
CREATE INDEX subscriptions_scope ON subscriptions (scope_type, scope_id);

-- One row per recipient per version. Rendered and permission-checked at send time.
CREATE TABLE mail_queue (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    version_id    TEXT NOT NULL REFERENCES versions (id) ON DELETE CASCADE,
    sender_label  TEXT,
    message       TEXT,
    created_at    INTEGER NOT NULL,
    sent_at       INTEGER,
    attempts      INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT,
    UNIQUE (user_id, version_id)
);
CREATE INDEX mail_queue_pending ON mail_queue (sent_at, attempts);
