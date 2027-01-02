-- Platform nodes have no owner. Reserve the public socket only after a
-- successful authenticated UDP round trip. Pending rows use a unique placeholder.
ALTER TABLE relay_servers
    ADD COLUMN personal_owner UUID UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
    ADD COLUMN personal_address TEXT,
    ADD COLUMN enrollment_hash TEXT UNIQUE,
    ADD COLUMN enrollment_until TIMESTAMPTZ,
    ADD COLUMN heartbeat_hash TEXT UNIQUE,
    ADD COLUMN probe_after TIMESTAMPTZ,
    ADD COLUMN reachable_until TIMESTAMPTZ,
    ADD CONSTRAINT personal_relay_identity CHECK (
        (personal_owner IS NULL AND key_ref NOT LIKE 'personal:%') OR
        (personal_owner IS NOT NULL AND personal_address IS NOT NULL
         AND key_ref LIKE 'personal:%' AND ssh_gateway_host IS NULL
         AND (wss_url IS NULL OR wss_url LIKE 'wss://urelay-' || id::text || '.tun.aixnn.com:%/v1/relay/ws/pinned/%'))
    );
