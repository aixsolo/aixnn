-- TOTP seeds are encrypted by the application before storage. Recovery codes and
-- sign-in challenges are stored only as SHA-256 hashes, never as plaintext.
CREATE TABLE account_totp_mfa (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    encrypted_secret BYTEA NOT NULL CHECK (octet_length(encrypted_secret) >= 28),
    enabled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE pending_totp_enrollments (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    encrypted_secret BYTEA NOT NULL CHECK (octet_length(encrypted_secret) >= 28),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX pending_totp_enrollments_account_expiry_idx
    ON pending_totp_enrollments(account_id, expires_at);

CREATE TABLE mfa_recovery_codes (
    code_hash CHAR(64) PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX mfa_recovery_codes_account_active_idx
    ON mfa_recovery_codes(account_id) WHERE used_at IS NULL;

CREATE TABLE mfa_signin_challenges (
    token_hash CHAR(64) PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0 AND attempts <= 5),
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX mfa_signin_challenges_account_active_idx
    ON mfa_signin_challenges(account_id, expires_at) WHERE consumed_at IS NULL;

CREATE TABLE auth_rate_limits (
    scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 80),
    subject_hash CHAR(64) NOT NULL,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts INTEGER NOT NULL DEFAULT 1 CHECK (attempts > 0),
    PRIMARY KEY(scope, subject_hash)
);
CREATE INDEX auth_rate_limits_window_started_idx
    ON auth_rate_limits(window_started_at);
