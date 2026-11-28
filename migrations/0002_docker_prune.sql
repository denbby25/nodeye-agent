CREATE TABLE docker_prune (
    id TEXT PRIMARY KEY,
    result BLOB,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
