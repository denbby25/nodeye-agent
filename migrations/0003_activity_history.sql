CREATE TABLE process_peak_sample (
    observed_at_millis INTEGER NOT NULL,
    metric             INTEGER NOT NULL,
    boot_id            TEXT NOT NULL,
    pid                INTEGER NOT NULL,
    started            INTEGER NOT NULL,
    name               TEXT NOT NULL,
    value              REAL NOT NULL
);
CREATE INDEX process_peak_sample_window
    ON process_peak_sample (metric, observed_at_millis);
CREATE INDEX process_peak_sample_retention ON process_peak_sample (observed_at_millis);

CREATE TABLE docker_event (
    observed_at_nanos INTEGER NOT NULL,
    resource_type     TEXT NOT NULL,
    action            TEXT NOT NULL,
    resource_id       TEXT NOT NULL,
    name              TEXT NOT NULL,
    PRIMARY KEY (observed_at_nanos, resource_type, action, resource_id)
) WITHOUT ROWID;
