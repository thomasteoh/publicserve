-- Auditors read the audit log, never content. Earlier releases left space
-- memberships and shares in place when a member became an auditor.
DELETE FROM space_members WHERE EXISTS (
    SELECT 1 FROM org_members m JOIN spaces s ON s.org_id = m.org_id
    WHERE s.id = space_members.space_id AND m.user_id = space_members.user_id AND m.role = 'auditor');
DELETE FROM report_grants WHERE EXISTS (
    SELECT 1 FROM org_members m JOIN reports r ON r.org_id = m.org_id
    WHERE r.id = report_grants.report_id AND m.user_id = report_grants.user_id AND m.role = 'auditor');

-- The bootstrap email only works once. After that, recovery is the
-- add-platform-admin command.
ALTER TABLE instance ADD COLUMN bootstrapped_at INTEGER;
UPDATE instance SET bootstrapped_at = unixepoch() WHERE EXISTS (SELECT 1 FROM users WHERE is_platform_admin = 1);

-- An unconfirmed authenticator belongs to the session that started setting it
-- up. Pending secrets from before this weren't bound to one, so drop them.
ALTER TABLE user_totp ADD COLUMN session_id TEXT;
DELETE FROM user_totp WHERE enabled_at IS NULL;

-- Erasure leaves nothing that identifies the person or signs them back in.
DELETE FROM user_totp WHERE user_id IN (SELECT id FROM users WHERE email LIKE '%@erased.invalid');
DELETE FROM recovery_codes WHERE user_id IN (SELECT id FROM users WHERE email LIKE '%@erased.invalid');
DELETE FROM user_identities WHERE user_id IN (SELECT id FROM users WHERE email LIKE '%@erased.invalid');
