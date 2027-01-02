-- Regions become trusted only after successful MFA, never after primary credentials alone.
ALTER TABLE mfa_signin_challenges ADD COLUMN region TEXT;
CREATE TABLE account_trusted_regions (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    region TEXT NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, region)
);
CREATE TABLE signin_region_cache (
    ip_hash CHAR(64) PRIMARY KEY,
    region TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
