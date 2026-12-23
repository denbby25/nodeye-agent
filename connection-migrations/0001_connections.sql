-- Both keys use monotonically increasing microseconds. The first observation
-- identifies a lifecycle, while revision orders changes including ties.
CREATE TABLE connection (
    id INTEGER PRIMARY KEY,
    revision INTEGER NOT NULL UNIQUE,
    flow TEXT,
    source TEXT NOT NULL,
    source_port INTEGER NOT NULL,
    destination TEXT NOT NULL,
    destination_port INTEGER NOT NULL,
    translated_source TEXT,
    translated_source_port INTEGER,
    translated_destination TEXT,
    translated_destination_port INTEGER,
    direction TEXT NOT NULL,
    protocol TEXT NOT NULL,
    status TEXT NOT NULL,
    kernel_state TEXT NOT NULL,
    outcome TEXT NOT NULL,
    expires INTEGER
);
CREATE UNIQUE INDEX active_flow ON connection(flow) WHERE flow IS NOT NULL;
CREATE INDEX by_direction ON connection(direction, revision);
CREATE INDEX by_status ON connection(status, revision);
CREATE INDEX by_port ON connection(destination_port, revision);
CREATE INDEX by_translated_port ON connection(translated_destination_port, revision)
    WHERE translated_destination_port IS NOT NULL;
CREATE INDEX by_source ON connection(source, revision);
CREATE INDEX by_destination ON connection(destination, revision);

CREATE INDEX by_translated_source ON connection(translated_source, revision)
    WHERE translated_source IS NOT NULL;
CREATE INDEX by_translated_destination ON connection(translated_destination, revision)
    WHERE translated_destination IS NOT NULL;

CREATE TABLE retention (retained INTEGER NOT NULL);
INSERT INTO retention VALUES (0);
CREATE TRIGGER connection_created AFTER INSERT ON connection BEGIN
    UPDATE retention SET retained = retained + 1;
END;
CREATE TRIGGER connection_removed AFTER DELETE ON connection BEGIN
    UPDATE retention SET retained = retained - 1;
END;
