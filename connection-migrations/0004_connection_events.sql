-- The connection table remains the live flow lookup and legacy client projection.
-- An event survives changes to (and retirement of) that projection.
CREATE TABLE connection_event (
    revision INTEGER PRIMARY KEY,
    received INTEGER NOT NULL,
    flow TEXT NOT NULL,
    connection_id INTEGER,
    source TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    destination TEXT NOT NULL,
    destination_port INTEGER NOT NULL,
    translated_source TEXT,
    translated_source_port INTEGER,
    translated_destination TEXT,
    translated_destination_port INTEGER,
    direction TEXT NOT NULL,
    direction_unknown INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    status TEXT NOT NULL,
    kernel_state TEXT NOT NULL,
    outcome TEXT NOT NULL
);
CREATE INDEX event_flow ON connection_event(flow,revision);
CREATE INDEX event_status ON connection_event(status,revision);
CREATE INDEX event_direction ON connection_event(direction,revision);
CREATE INDEX event_port ON connection_event(destination_port,revision);
ALTER TABLE retention ADD COLUMN events INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER event_created AFTER INSERT ON connection_event BEGIN
    UPDATE retention SET events = events + 1;
END;
CREATE TRIGGER event_removed AFTER DELETE ON connection_event BEGIN
    UPDATE retention SET events = events - 1;
END;
