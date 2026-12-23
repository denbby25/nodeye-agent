ALTER TABLE process_usage_snapshot ADD COLUMN disk_available INTEGER NOT NULL DEFAULT 0;
ALTER TABLE process_usage_snapshot ADD COLUMN network_available INTEGER NOT NULL DEFAULT 0;
