-- Count stored rows, not occurrences. The existing (category, observed, id)
-- index lets each batch evict only its excess without scanning the history.
CREATE TABLE event_limit (
    category TEXT PRIMARY KEY,
    retained INTEGER NOT NULL DEFAULT 0,
    max_rows INTEGER NOT NULL DEFAULT 100000
) WITHOUT ROWID;
INSERT INTO event_limit(category) VALUES
    ('failed_login'), ('blocked_ip'), ('authentication'), ('security'),
    ('firewall'), ('kernel'), ('network'), ('services'), ('containers'),
    ('scheduled'), ('web'), ('database'), ('mail'), ('other');
UPDATE event_limit SET retained = (
    SELECT count(*) FROM event WHERE event.category = event_limit.category
);

CREATE TRIGGER event_count_insert AFTER INSERT ON event BEGIN
    UPDATE event_limit SET retained = retained + 1 WHERE category = NEW.category;
END;
CREATE TRIGGER event_count_delete AFTER DELETE ON event BEGIN
    UPDATE event_limit SET retained = retained - 1 WHERE category = OLD.category;
END;

-- Security summaries expire by age independently of detail row eviction.
CREATE TABLE failed_login_minute (
    minute INTEGER PRIMARY KEY,
    observed INTEGER NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE TABLE blocked_address (
    ip TEXT PRIMARY KEY,
    observed INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX blocked_address_time ON blocked_address(observed);
DROP INDEX event_blocks;

-- Live reads only need to subtract records awaiting the next hourly cleanup.
CREATE TABLE security_totals (
    failed_logins INTEGER NOT NULL,
    blocked_ips INTEGER NOT NULL
);
INSERT INTO security_totals VALUES(0, 0);
CREATE TRIGGER failed_insert AFTER INSERT ON failed_login_minute BEGIN
    UPDATE security_totals SET failed_logins = failed_logins + NEW.attempts;
END;
CREATE TRIGGER failed_update AFTER UPDATE OF attempts ON failed_login_minute BEGIN
    UPDATE security_totals SET failed_logins = failed_logins + NEW.attempts - OLD.attempts;
END;
CREATE TRIGGER failed_delete AFTER DELETE ON failed_login_minute BEGIN
    UPDATE security_totals SET failed_logins = failed_logins - OLD.attempts;
END;
CREATE TRIGGER blocked_insert AFTER INSERT ON blocked_address BEGIN
    UPDATE security_totals SET blocked_ips = blocked_ips + 1;
END;
CREATE TRIGGER blocked_delete AFTER DELETE ON blocked_address BEGIN
    UPDATE security_totals SET blocked_ips = blocked_ips - 1;
END;
