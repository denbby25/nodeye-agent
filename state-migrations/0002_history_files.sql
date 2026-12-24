-- Each history database alternates between two sibling files. A single
-- journal transaction switches all active files and records the prune.
CREATE TABLE history_file (
    name BLOB PRIMARY KEY,
    alternate BOOLEAN NOT NULL DEFAULT FALSE,
    cleanup BOOLEAN NOT NULL DEFAULT FALSE
) WITHOUT ROWID;
