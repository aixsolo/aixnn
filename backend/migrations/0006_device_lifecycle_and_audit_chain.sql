-- Device governance must be enforced by the control plane, not merely
-- represented in the desktop's local state.  A transfer is deliberately a
-- two-party state machine; the endpoint installation proof is required when
-- the new owner accepts it.
ALTER TABLE devices DROP CONSTRAINT devices_status_check;
ALTER TABLE devices ADD CONSTRAINT devices_status_check CHECK (
    status IN ('unclaimed', 'active', 'transfer_pending', 'isolated', 'suspended', 'revoked', 'retired')
);

CREATE TABLE device_transfers (
    id UUID PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    from_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    to_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'cancelled', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    cancelled_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (from_account_id <> to_account_id)
);
CREATE UNIQUE INDEX device_transfers_one_pending_per_device
    ON device_transfers(device_id) WHERE status = 'pending';
CREATE INDEX device_transfers_recipient_pending_idx
    ON device_transfers(to_account_id, expires_at) WHERE status = 'pending';

-- Auditors are an explicit, metadata-only relationship.  They are never a
-- substitute for an Access Grant and therefore cannot create a session.
CREATE TABLE device_roles (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'auditor')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, account_id, role)
);
CREATE INDEX device_roles_audit_idx ON device_roles(account_id, device_id) WHERE role = 'auditor';

-- The audit chain is append-only from this migration forward.  The singleton
-- head row is locked for every append, making concurrent writes part of one
-- verifiable sequence.  No secret-bearing fields are admitted by the API.
ALTER TABLE audit_events ADD COLUMN previous_hash CHAR(64);
ALTER TABLE audit_events ADD COLUMN event_hash CHAR(64);
CREATE UNIQUE INDEX audit_events_event_hash_unique ON audit_events(event_hash) WHERE event_hash IS NOT NULL;
CREATE TABLE audit_chain_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    head_hash CHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO audit_chain_state(singleton, head_hash)
VALUES(TRUE, repeat('0', 64)) ON CONFLICT (singleton) DO NOTHING;
