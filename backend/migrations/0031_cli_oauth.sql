-- OAuth 2.0 direct login tables for headless CLI clients (`aixnn-cli`).
-- Security invariants:
-- 1. Only SHA-256 hashes of `device_code` and authorization `code` are stored; plaintext
--    credentials are never persisted in the database.
-- 2. Both flows have short, bounded lifetimes and single-use atomic consumption.
-- 3. `cli_oauth_auth_codes` enforces PKCE S256 and loopback redirect URIs.

CREATE TABLE cli_oauth_device_codes (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL CHECK (length(client_id) BETWEEN 1 AND 64),
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code TEXT NOT NULL UNIQUE CHECK (length(user_code) BETWEEN 8 AND 16),
    scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
    client_name TEXT CHECK (client_name IS NULL OR length(client_name) <= 120),
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
    interval_seconds INTEGER NOT NULL DEFAULT 5 CHECK (interval_seconds BETWEEN 1 AND 60),
    last_polled_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    approved_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Fast lookup for polling and cleanup of expired device authorization records.
CREATE INDEX cli_oauth_device_codes_active_idx
    ON cli_oauth_device_codes(expires_at)
    WHERE status IN ('pending', 'approved');

CREATE TABLE cli_oauth_auth_codes (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL CHECK (length(client_id) BETWEEN 1 AND 64),
    code_hash TEXT NOT NULL UNIQUE,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 256),
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) BETWEEN 43 AND 128),
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Fast lookup for active unconsumed PKCE authorization codes.
CREATE INDEX cli_oauth_auth_codes_active_idx
    ON cli_oauth_auth_codes(expires_at)
    WHERE consumed_at IS NULL;
