-- Summaries of newly collected readings. Legacy history still reads metric_batches.
CREATE TABLE chart_statistics (
    series INTEGER NOT NULL,
    width_ms INTEGER NOT NULL,
    start_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    bucket BLOB NOT NULL,
    PRIMARY KEY (series, width_ms, start_ms)
) WITHOUT ROWID;
CREATE INDEX chart_statistics_age ON chart_statistics (start_ms);

-- Timestamp lookup includes older ten-second slots without rewriting them.
CREATE INDEX process_usage_time ON process_usage_snapshot (observed_at_millis);
