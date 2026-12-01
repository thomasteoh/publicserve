-- Phase 3: background jobs, slug aliases, version withdrawal, org settings.

CREATE TABLE jobs (
    name         TEXT PRIMARY KEY,
    next_run_at  INTEGER NOT NULL,
    last_run_at  INTEGER,
    last_ok      INTEGER,
    last_error   TEXT
);

-- Old slugs keep working after a rename. Aliases count as taken slugs.
CREATE TABLE report_aliases (
    space_id    TEXT NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    report_id   TEXT NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (space_id, slug)
);

-- A withdrawn version keeps its row so audit references resolve, but its files are gone.
ALTER TABLE versions ADD COLUMN withdrawn_at INTEGER;

CREATE TABLE org_settings (
    org_id         TEXT PRIMARY KEY REFERENCES orgs (id) ON DELETE CASCADE,
    content_hosts  TEXT NOT NULL DEFAULT ''
);
