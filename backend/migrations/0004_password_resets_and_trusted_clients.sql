-- Password-reset artifacts and trusted sign-in clients are deliberately
-- separate from endpoint devices and access grants.  Neither table conveys
-- device access or capability authorization.
CREATE TABLE password_resets (
    token_hash CHAR(64) PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX password_resets_account_active_idx
    ON password_resets(account_id, expires_at) WHERE consumed_at IS NULL;

CREATE TABLE trusted_signin_clients (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX trusted_signin_clients_account_active_idx
    ON trusted_signin_clients(account_id, created_at DESC) WHERE revoked_at IS NULL;

-- Sessions made with a trusted client remain ordinary account sessions. This
-- nullable attribution permits client revocation to terminate only sessions
-- created by that client; it never changes grants or device ownership.
ALTER TABLE sessions
    ADD COLUMN trusted_client_id UUID REFERENCES trusted_signin_clients(id) ON DELETE SET NULL;
CREATE INDEX sessions_trusted_client_active_idx
    ON sessions(trusted_client_id, expires_at) WHERE revoked_at IS NULL;
