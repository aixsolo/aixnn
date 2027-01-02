CREATE TABLE agent_mesh_pairing_codes (
    code_hash BYTEA PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);
CREATE INDEX agent_mesh_pairing_codes_account_expiry_idx
    ON agent_mesh_pairing_codes(account_id, expires_at);

CREATE TABLE agent_mesh_endpoints (
    mesh_id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key) = 32),
    host_label TEXT NOT NULL CHECK (char_length(btrim(host_label)) >= 1 AND octet_length(host_label) <= 96),
    state TEXT NOT NULL CHECK (state IN ('active', 'paused', 'revoked')),
    generation BIGINT NOT NULL DEFAULT 1 CHECK (generation >= 1),
    last_seq BIGINT NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX agent_mesh_endpoints_account_mesh_idx
    ON agent_mesh_endpoints(account_id, mesh_id);

CREATE TABLE agent_mesh_teams (
    mesh_id UUID NOT NULL REFERENCES agent_mesh_endpoints(mesh_id) ON DELETE CASCADE,
    team_id TEXT NOT NULL CHECK (team_id COLLATE "C" ~ '^[A-Za-z0-9_-]{1,64}$'),
    display_name TEXT NOT NULL CHECK (char_length(btrim(display_name)) >= 1 AND octet_length(display_name) <= 96),
    PRIMARY KEY (mesh_id, team_id)
);
