-- Linking a provider from a signed-in session: the account it attaches to.
ALTER TABLE oidc_logins ADD COLUMN link_user_id TEXT;

-- Recovery codes are now a keyed hash (HMAC under the audit key of the version
-- they were made with, which is kept for good). NULL marks the older unsalted
-- SHA-256 codes, still accepted until replaced.
ALTER TABLE recovery_codes ADD COLUMN key_version INTEGER;
