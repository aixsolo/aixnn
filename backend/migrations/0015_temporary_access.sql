-- Short-lived verification credentials are deliberately separate from
-- accounts, devices, and durable Access Grants. The plaintext credential is
-- returned once at creation and is never persisted.
CREATE TABLE device_temporary_access (
    id UUID PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    created_by_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    verifier TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('password', 'one_time_code')),
    purpose TEXT NOT NULL CHECK (length(purpose) BETWEEN 1 AND 160),
    capabilities JSONB NOT NULL CHECK (jsonb_typeof(capabilities) = 'array' AND jsonb_array_length(capabilities) > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    max_uses INTEGER NOT NULL CHECK (max_uses > 0 AND max_uses <= 100),
    uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX device_temporary_access_active_idx
    ON device_temporary_access(device_id, expires_at)
    WHERE revoked_at IS NULL;
