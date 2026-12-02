-- Uploads in progress. A row goes in before any file is written and comes out
-- in the transaction that commits the version. Only these are ever swept, so
-- files the database doesn't know about (another instance's, or ones a
-- restored backup predates) are never deleted.
CREATE TABLE pending_uploads (
    version_id  TEXT PRIMARY KEY,
    started_at  INTEGER NOT NULL
);

-- Notification retries back off over about a day instead of five minutes.
ALTER TABLE mail_queue ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;
