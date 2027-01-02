-- device_id is part of the signed audit payload. SET NULL would invalidate history.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_device_id_fkey;

-- Account tokens from desktop installations can be revoked independently.
ALTER TABLE sessions ADD COLUMN installation_id text;
CREATE INDEX sessions_installation_idx ON sessions(installation_id) WHERE revoked_at IS NULL;
