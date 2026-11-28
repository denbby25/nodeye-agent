CREATE TABLE IF NOT EXISTS metric_batches (
    id INTEGER PRIMARY KEY,
    observed_at_millis INTEGER NOT NULL,
    batch BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS metric_batches_observed_at
    ON metric_batches (observed_at_millis);

DROP TABLE IF EXISTS docker_inventory;

CREATE TABLE IF NOT EXISTS container_operation (
    id TEXT PRIMARY KEY,
    request BLOB NOT NULL,
    result BLOB,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
