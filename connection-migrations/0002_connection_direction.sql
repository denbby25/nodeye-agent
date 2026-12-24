-- NULL marks pre-upgrade rows. Only active flows are reconsidered on observation.
ALTER TABLE connection ADD COLUMN direction_unknown INTEGER;
ALTER TABLE connection ADD COLUMN socket_key TEXT;
CREATE INDEX by_socket ON connection(socket_key, revision)
    WHERE socket_key IS NOT NULL AND direction_unknown = 0;
-- A correction can move a live row out of a direction or port filter.
ALTER TABLE retention ADD COLUMN direction_revision INTEGER NOT NULL DEFAULT 0;
