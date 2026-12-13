ALTER TABLE container_operation ADD COLUMN worker_ready BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE container_operation ADD COLUMN worker_handoff BLOB;

CREATE TABLE container_operation_progress (
    operation_id TEXT NOT NULL REFERENCES container_operation (id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    event BLOB NOT NULL,
    PRIMARY KEY (operation_id, sequence)
);
