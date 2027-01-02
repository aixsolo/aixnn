-- Upgrade personal relay identity constraint to allow Cloudflare-proxied trusted
-- TLS endpoints (wss://urelay-<id>.<domain>[:<port>]/v1/relay/ws) alongside the
-- legacy self-signed pinned endpoints used by offline tests and older nodes.
ALTER TABLE relay_servers
    DROP CONSTRAINT IF EXISTS personal_relay_identity;

ALTER TABLE relay_servers
    ADD COLUMN IF NOT EXISTS cf_hostname TEXT,
    ADD COLUMN IF NOT EXISTS cf_dns_record_id TEXT,
    ADD COLUMN IF NOT EXISTS cf_origin_rule_id TEXT,
    ADD COLUMN IF NOT EXISTS cf_public_port INTEGER,
    ADD CONSTRAINT personal_relay_identity CHECK (
        (personal_owner IS NULL AND key_ref NOT LIKE 'personal:%') OR
        (personal_owner IS NOT NULL AND personal_address IS NOT NULL
         AND key_ref LIKE 'personal:%' AND ssh_gateway_host IS NULL
         AND (
             wss_url IS NULL
             OR wss_url LIKE 'wss://urelay-' || id::text || '.tun.aixnn.com:%/v1/relay/ws/pinned/%'
             OR wss_url LIKE 'wss://urelay-' || id::text || '.%/v1/relay/ws'
         ))
    );

-- Persist non-secret metadata for issued Orca pairing links so links can default
-- to permanent (expires_at IS NULL) while remaining auditable and manually revocable.
-- The raw orc1_ bearer token is never stored in the database.
CREATE TABLE IF NOT EXISTS orca_links (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    relay_node_id UUID REFERENCES relay_servers(id) ON DELETE SET NULL,
    relay_name TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL,
    personal BOOLEAN NOT NULL DEFAULT FALSE,
    label TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_orca_links_account
    ON orca_links (account_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_orca_links_relay_revoked
    ON orca_links (relay_node_id, revoked_at)
    WHERE revoked_at IS NOT NULL;
