-- Start from zero without scanning or rewriting existing history. Deletes
-- can still affect pre-upgrade rows until the first full prune.
CREATE TABLE agent_data_counts (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    metrics INTEGER NOT NULL,
    charts INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    spans INTEGER NOT NULL,
    docker_events INTEGER NOT NULL
);

INSERT INTO agent_data_counts VALUES (1,0,0,0,0,0);

CREATE TRIGGER metric_batches_count_insert AFTER INSERT ON metric_batches BEGIN
    UPDATE agent_data_counts SET metrics = metrics + 1 WHERE id = 1;
END;
CREATE TRIGGER metric_batches_count_delete AFTER DELETE ON metric_batches BEGIN
    UPDATE agent_data_counts SET metrics = max(0, metrics - 1) WHERE id = 1;
END;

CREATE TRIGGER chart_statistics_count_insert AFTER INSERT ON chart_statistics BEGIN
    UPDATE agent_data_counts SET charts = charts + 1 WHERE id = 1;
END;
CREATE TRIGGER chart_statistics_count_delete AFTER DELETE ON chart_statistics BEGIN
    UPDATE agent_data_counts SET charts = max(0, charts - 1) WHERE id = 1;
END;

CREATE TRIGGER process_usage_snapshot_count_insert AFTER INSERT ON process_usage_snapshot BEGIN
    UPDATE agent_data_counts SET samples = samples + 1 WHERE id = 1;
END;
CREATE TRIGGER process_usage_snapshot_count_delete AFTER DELETE ON process_usage_snapshot BEGIN
    UPDATE agent_data_counts SET samples = max(0, samples - 1) WHERE id = 1;
END;

CREATE TRIGGER process_usage_span_count_insert AFTER INSERT ON process_usage_span BEGIN
    UPDATE agent_data_counts SET spans = spans + 1 WHERE id = 1;
END;
CREATE TRIGGER process_usage_span_count_delete AFTER DELETE ON process_usage_span BEGIN
    UPDATE agent_data_counts SET spans = max(0, spans - 1) WHERE id = 1;
END;

CREATE TRIGGER docker_event_count_insert AFTER INSERT ON docker_event BEGIN
    UPDATE agent_data_counts SET docker_events = docker_events + 1 WHERE id = 1;
END;
CREATE TRIGGER docker_event_count_delete AFTER DELETE ON docker_event BEGIN
    UPDATE agent_data_counts SET docker_events = max(0, docker_events - 1) WHERE id = 1;
END;
