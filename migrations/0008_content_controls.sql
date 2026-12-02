-- Report code may open new windows only where an org admin allows it. A popup
-- can carry data to any site, which nothing else in the sandbox permits.
ALTER TABLE org_settings ADD COLUMN allow_popups INTEGER NOT NULL DEFAULT 0;

-- One row per opening of a share link. A view counts the first time a
-- document loads under that opening's capability, so moving between pages of
-- a multi-page report is one view, and link previews that never load the
-- report don't use one up.
CREATE TABLE share_link_views (
    link_id    TEXT NOT NULL REFERENCES share_links (id) ON DELETE CASCADE,
    nonce      TEXT NOT NULL,
    first_at   INTEGER NOT NULL,
    PRIMARY KEY (link_id, nonce)
);
