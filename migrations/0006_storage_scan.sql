-- Readers use the previous generation until the entire walk succeeds.
CREATE TABLE storage_scan (
    mount TEXT PRIMARY KEY NOT NULL,
    revision INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE storage_listing (
    mount TEXT NOT NULL,
    revision INTEGER NOT NULL,
    directory TEXT NOT NULL,
    listing BLOB NOT NULL,
    PRIMARY KEY (mount, revision, directory)
) WITHOUT ROWID;
