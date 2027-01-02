-- Temporary credentials authorize one short-lived direct session without
-- creating a durable access_grants row.  The direct session still retains an
-- exact temporary-access identity for revocation and lifecycle cleanup.
ALTER TABLE direct_ctun_sessions
    ALTER COLUMN access_grant_id DROP NOT NULL;

ALTER TABLE direct_ctun_sessions
    ADD COLUMN temporary_access_id UUID REFERENCES device_temporary_access(id) ON DELETE RESTRICT;

ALTER TABLE direct_ctun_sessions
    ADD CONSTRAINT direct_ctun_sessions_one_authorizer CHECK (
        (access_grant_id IS NOT NULL) <> (temporary_access_id IS NOT NULL)
    );

CREATE INDEX direct_ctun_sessions_temporary_access_idx
    ON direct_ctun_sessions(temporary_access_id, expires_at)
    WHERE revoked_at IS NULL;
