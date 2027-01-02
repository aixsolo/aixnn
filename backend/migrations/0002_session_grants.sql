-- Opaque, short-lived artifacts derived from durable access grants.  Only a
-- SHA-256 digest of the random artifact (and of the caller nonce) is stored.
CREATE TABLE session_grants (
    token_hash CHAR(64) PRIMARY KEY,
    access_grant_id UUID NOT NULL REFERENCES access_grants(id) ON DELETE RESTRICT,
    subject_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    capability TEXT NOT NULL,
    nonce_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (length(capability) BETWEEN 1 AND 120)
);
CREATE INDEX session_grants_active_idx
    ON session_grants(subject_account_id, device_id, expires_at)
    WHERE consumed_at IS NULL;
