-- Keep one connection per lifecycle. Only status transitions add observations.
CREATE TABLE connection_observation (
    connection_id INTEGER NOT NULL REFERENCES connection(id) ON DELETE CASCADE,
    observed INTEGER NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (connection_id, observed)
) WITHOUT ROWID;

CREATE TRIGGER connection_first_observation AFTER INSERT ON connection BEGIN
    INSERT INTO connection_observation VALUES (NEW.id, NEW.revision, NEW.status);
END;

CREATE TRIGGER connection_status_changed AFTER UPDATE OF status ON connection
WHEN OLD.status <> NEW.status BEGIN
    INSERT INTO connection_observation VALUES (NEW.id, NEW.revision, NEW.status);
END;
