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

-- A move into an organization refused partway left the item personal and
-- linked to the shared folder it was moving into, until December 2026. Such
-- a link gives no one the item: every way to reach an item through a shared
-- folder goes through a membership of the item's own organization. Moved
-- into another organization later, though, the item showed to anyone in
-- both who reaches that folder. Nothing links an item to another
-- organization's shared folder now, so every link that does is one of
-- these, and goes.
DELETE FROM ciphers_collections
WHERE NOT EXISTS (
    SELECT 1
    FROM ciphers
    JOIN collections ON collections.org_uuid = ciphers.organization_uuid
    WHERE ciphers.uuid = ciphers_collections.cipher_uuid
      AND collections.uuid = ciphers_collections.collection_uuid
);
