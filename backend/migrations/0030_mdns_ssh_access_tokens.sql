-- MagicDNS SSH access tokens (`mdns-<token>.aixnn.com`) allow bounded, revocable
-- native SSH and clientless browser WebSSH access without sharing account sessions.
-- Only SHA-256 token digests are stored; plaintext tokens are returned once at creation.
CREATE TABLE device_ssh_access_tokens (
    id UUID PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    created_by_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL CHECK (length(token_prefix) BETWEEN 4 AND 12),
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    allowed_username TEXT CHECK (allowed_username IS NULL OR (length(allowed_username) BETWEEN 1 AND 64)),
    allow_native_ssh BOOLEAN NOT NULL DEFAULT TRUE,
    allow_web_ssh BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX device_ssh_access_tokens_device_active_idx
    ON device_ssh_access_tokens(device_id, expires_at)
    WHERE revoked_at IS NULL;

-- Extend direct_ctun_sessions so native `ssh-proxy` sessions authorized by an SSH
-- access token share the exact same live revocation and lifecycle teardown paths.
ALTER TABLE direct_ctun_sessions
    ADD COLUMN ssh_access_token_id UUID REFERENCES device_ssh_access_tokens(id) ON DELETE RESTRICT;

ALTER TABLE direct_ctun_sessions
    DROP CONSTRAINT direct_ctun_sessions_one_authorizer;

ALTER TABLE direct_ctun_sessions
    ADD CONSTRAINT direct_ctun_sessions_one_authorizer CHECK (
        (
            (access_grant_id IS NOT NULL)::int
            + (temporary_access_id IS NOT NULL)::int
            + (ssh_access_token_id IS NOT NULL)::int
        ) = 1
    );

CREATE INDEX direct_ctun_sessions_ssh_access_token_idx
    ON direct_ctun_sessions(ssh_access_token_id, expires_at)
    WHERE revoked_at IS NULL;
