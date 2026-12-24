CREATE TABLE container_operation (
    id TEXT PRIMARY KEY,
    request BLOB NOT NULL,
    result BLOB,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    worker_ready BOOLEAN NOT NULL DEFAULT FALSE,
    worker_handoff BLOB
);
CREATE TABLE container_operation_progress (
    operation_id TEXT NOT NULL REFERENCES container_operation (id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    event BLOB NOT NULL,
    PRIMARY KEY (operation_id, sequence)
);
CREATE TABLE docker_prune (
    id TEXT PRIMARY KEY,
    result BLOB,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
