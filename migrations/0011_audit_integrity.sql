-- The newest event of each chain, updated in the same transaction as every
-- append. Verification checks each chain ends where its head says, that every
-- organisation has a chain, and that no head has lost its chain.
CREATE TABLE audit_heads (
    chain  TEXT PRIMARY KEY,
    seq    INTEGER NOT NULL,
    mac    BLOB NOT NULL
);
INSERT INTO audit_heads (chain, seq, mac)
SELECT e.chain, e.seq, e.mac FROM audit_events e
WHERE e.seq = (SELECT MAX(seq) FROM audit_events WHERE chain = e.chain);

-- The guard now names the one chain, and how far, that may be deleted, and it
-- fails closed: with no guard row, nothing can be deleted.
ALTER TABLE audit_guard ADD COLUMN chain TEXT;
ALTER TABLE audit_guard ADD COLUMN through_seq INTEGER;
DROP TRIGGER audit_no_delete;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
WHEN NOT EXISTS (
    SELECT 1 FROM audit_guard g WHERE g.id = 1 AND g.purging = 1 AND g.chain = OLD.chain
    AND (g.through_seq IS NULL OR OLD.seq <= g.through_seq))
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_guard_kept BEFORE DELETE ON audit_guard
BEGIN SELECT RAISE(ABORT, 'the audit guard row is permanent'); END;

-- A MAC of a fixed string under the current audit key. The server refuses to
-- start with a different master key, and rotation refuses a previous key that
-- doesn't match, even on an instance with no organisations yet.
ALTER TABLE instance ADD COLUMN key_check BLOB;

-- Whether API tokens and share links made under a retired key still work.
-- rotate-keys --revoke-old clears it, for rotations after a key was exposed.
ALTER TABLE retired_keys ADD COLUMN accept_tokens INTEGER NOT NULL DEFAULT 1;
