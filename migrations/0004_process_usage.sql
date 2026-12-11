DROP TABLE process_peak_sample;

CREATE TABLE process_usage_snapshot (
    slot               INTEGER PRIMARY KEY,
    observed_at_millis INTEGER NOT NULL,
    cpu_available      INTEGER NOT NULL,
    memory_available   INTEGER NOT NULL
);

CREATE TABLE process_usage_span (
    metric     INTEGER NOT NULL,
    boot_id    TEXT NOT NULL,
    pid        INTEGER NOT NULL,
    started    INTEGER NOT NULL,
    first_slot INTEGER NOT NULL,
    last_slot  INTEGER NOT NULL,
    name       TEXT NOT NULL,
    value      REAL NOT NULL,
    PRIMARY KEY (last_slot, metric, boot_id, pid, started)
) WITHOUT ROWID;
