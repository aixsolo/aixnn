ALTER TABLE access_grants
    ADD COLUMN starts_at TIMESTAMPTZ;

-- Existing grants may already be expired. Their historical creation time is
-- the only safe start boundary; using now() would make every old grant violate
-- the ordering constraint during this migration.
UPDATE access_grants
SET starts_at = created_at
WHERE starts_at IS NULL;

ALTER TABLE access_grants
    ALTER COLUMN starts_at SET DEFAULT now(),
    ALTER COLUMN starts_at SET NOT NULL;

ALTER TABLE access_grants
    ADD CONSTRAINT access_grants_schedule_order CHECK (starts_at < expires_at);

CREATE INDEX access_grants_schedule_idx
    ON access_grants(subject_account_id, device_id, starts_at, expires_at)
    WHERE revoked_at IS NULL;
