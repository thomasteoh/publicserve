-- Sign-in hardening: strict browser binding, authenticator-app second factor,
-- and sign-in through OpenID Connect providers.

-- Sign-in links must be opened in the browser that asked for them, for
-- anyone in an org that turns this on.
ALTER TABLE org_settings ADD COLUMN strict_link_browser INTEGER NOT NULL DEFAULT 0;
-- Org admins must use a second factor.
ALTER TABLE org_settings ADD COLUMN require_mfa_admins INTEGER NOT NULL DEFAULT 0;

-- When this session completed a second factor (or signed in through a provider
-- trusted to have done so). NULL means not yet.
ALTER TABLE sessions ADD COLUMN mfa_at INTEGER;
ALTER TABLE sessions ADD COLUMN method TEXT NOT NULL DEFAULT 'email';

CREATE TABLE user_totp (
    user_id       TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret_ct     BLOB NOT NULL,        -- sealed with the instance MFA key, AAD = user id
    key_version   INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    enabled_at    INTEGER,              -- NULL until the first code is confirmed
    last_step     INTEGER NOT NULL DEFAULT 0   -- stops a code being used twice
);

CREATE TABLE recovery_codes (
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   BLOB NOT NULL,
    used_at     INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

-- A person's account at an OpenID Connect provider, by issuer and subject.
CREATE TABLE user_identities (
    issuer      TEXT NOT NULL,
    subject     TEXT NOT NULL,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider    TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    last_used_at INTEGER,
    PRIMARY KEY (issuer, subject)
);
CREATE INDEX user_identities_user ON user_identities (user_id);

-- Sign-ins in flight: state, nonce and PKCE verifier, for 10 minutes.
CREATE TABLE oidc_logins (
    state_hash    BLOB PRIMARY KEY,
    provider      TEXT NOT NULL,
    nonce         TEXT NOT NULL,
    verifier      TEXT NOT NULL,
    browser_hash  BLOB NOT NULL,
    created_at    INTEGER NOT NULL
);
