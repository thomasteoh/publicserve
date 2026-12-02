-- An item that failed is skipped until it changes, rather than downloaded again
-- every run. failed_hash is the manifest hash that failed; manifest_hash stays
-- the last one that published ('' if none has).
ALTER TABLE source_items ADD COLUMN failed_hash TEXT;
ALTER TABLE source_items ADD COLUMN last_error TEXT;
