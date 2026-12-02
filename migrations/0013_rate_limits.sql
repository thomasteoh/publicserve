-- Wrong passcodes per share link, from any address. Enough of them locks the
-- link for a while, so guessing from many addresses at once doesn't work.
ALTER TABLE share_links ADD COLUMN passcode_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE share_links ADD COLUMN passcode_locked_until INTEGER;
