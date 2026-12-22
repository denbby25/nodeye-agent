CREATE TABLE position (
    source TEXT PRIMARY KEY,
    cursor TEXT NOT NULL
);
CREATE TABLE event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed INTEGER NOT NULL,
    category TEXT NOT NULL,
    level TEXT NOT NULL,
    service TEXT NOT NULL,
    message TEXT NOT NULL,
    ip TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    bucket INTEGER,
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    login_user TEXT,
    pending TEXT
);
CREATE INDEX event_time ON event(observed, id);
CREATE INDEX event_category ON event(category, observed, id);
CREATE INDEX event_blocks ON event(ip, observed) WHERE category='blocked_ip';
CREATE INDEX event_pending ON event(id) WHERE pending IS NOT NULL;
CREATE INDEX event_duplicates ON event(fingerprint, observed);
CREATE UNIQUE INDEX event_group ON event(bucket,fingerprint,level) WHERE bucket IS NOT NULL;
