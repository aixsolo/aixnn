CREATE TABLE direct_ctun_sessions (
    id UUID PRIMARY KEY,
    access_grant_id UUID NOT NULL REFERENCES access_grants(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    capability TEXT NOT NULL,
    nonce_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX direct_ctun_sessions_device_active_idx ON direct_ctun_sessions(device_id,expires_at) WHERE revoked_at IS NULL;
