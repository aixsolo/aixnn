-- Presence is deliberately limited to liveness. Candidate addresses and CTUN
-- packets are short lived in memory and never persisted or audited.
CREATE TABLE device_presence (
    device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX device_presence_live_idx ON device_presence(expires_at);

-- A relay ticket is derived by consuming exactly one session grant. Only
-- digests of random tickets are retained; relay contents are never stored.
CREATE TABLE relay_tickets (
    id UUID PRIMARY KEY,
    access_grant_id UUID NOT NULL REFERENCES access_grants(id) ON DELETE RESTRICT,
    subject_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    capability TEXT NOT NULL,
    initiator_ticket_hash CHAR(64) NOT NULL UNIQUE,
    responder_ticket_hash CHAR(64) UNIQUE,
    initiator_connected_at TIMESTAMPTZ,
    responder_connected_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (length(capability) BETWEEN 1 AND 120)
);
CREATE INDEX relay_tickets_active_idx ON relay_tickets(device_id, expires_at)
    WHERE initiator_connected_at IS NULL OR responder_connected_at IS NULL;
