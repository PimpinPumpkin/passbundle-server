-- Keykeeper: an item's files are never lost or left half made (DESIGN.md,
-- "An item's files: never lost or left half made", in the meta repo).
--
-- A file whose row an app asked for (POST /ciphers/<id>/attachment/v2) and
-- whose upload, the second request, hasn't finished. The upload removes it.
-- One that's refused or fails deletes the file's row, and whatever of the
-- file was written, and keeps this as cancelled, so the app's own clean-up
-- after a failed upload, a delete of that row, is answered as done. A daily
-- job deletes the row of a file a day old that never came, and forgets what
-- was cancelled a day ago. Not a foreign key to attachments: it outlives the
-- row it cancels.
CREATE TABLE attachment_uploads (
    attachment_id TEXT      NOT NULL PRIMARY KEY,
    cipher_uuid   TEXT      NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    -- Who asked for the row: only they upload its file, and only their
    -- refused upload deletes it.
    user_uuid     TEXT      NOT NULL,
    created_at    TIMESTAMP NOT NULL,
    cancelled_at  TIMESTAMP
);

CREATE INDEX attachment_uploads_created_at ON attachment_uploads (created_at);

