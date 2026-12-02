-- When a withdrawn version's files were deleted. Housekeeping deletes any it
-- finds withdrawn without this, such as after a crash between the two steps.
ALTER TABLE versions ADD COLUMN files_removed_at INTEGER;
UPDATE versions SET files_removed_at = withdrawn_at WHERE withdrawn_at IS NOT NULL;

-- Indexes for the queries that run daily or on every page of the audit log.
CREATE INDEX IF NOT EXISTS audit_events_chain_ts ON audit_events (chain, ts_ms);
CREATE INDEX IF NOT EXISTS audit_events_actor ON audit_events (actor_id);
CREATE INDEX IF NOT EXISTS audit_events_target ON audit_events (target_id);
CREATE INDEX IF NOT EXISTS reports_org ON reports (org_id);
CREATE INDEX IF NOT EXISTS share_links_org ON share_links (org_id);
CREATE INDEX IF NOT EXISTS share_links_version ON share_links (version_id);
CREATE INDEX IF NOT EXISTS versions_withdrawn ON versions (withdrawn_at) WHERE files_removed_at IS NULL;

-- Follows of a space or report that no longer exists.
DELETE FROM subscriptions WHERE scope_type = 'space' AND scope_id NOT IN (SELECT id FROM spaces);
DELETE FROM subscriptions WHERE scope_type = 'report' AND scope_id NOT IN (SELECT id FROM reports);
CREATE TRIGGER spaces_unfollow AFTER DELETE ON spaces
BEGIN DELETE FROM subscriptions WHERE scope_type = 'space' AND scope_id = OLD.id; END;
CREATE TRIGGER reports_unfollow AFTER DELETE ON reports
BEGIN DELETE FROM subscriptions WHERE scope_type = 'report' AND scope_id = OLD.id; END;
