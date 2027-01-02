ALTER TABLE devices
    ADD COLUMN form_factor TEXT NOT NULL DEFAULT 'desktop'
        CHECK (form_factor IN ('desktop', 'linux_headless', 'android_wireless')),
    ADD COLUMN receiver_public_key BYTEA UNIQUE,
    ADD CONSTRAINT devices_receiver_identity_check CHECK (
        (form_factor = 'desktop' AND receiver_public_key IS NULL)
        OR (form_factor <> 'desktop' AND receiver_public_key IS NOT NULL
            AND octet_length(receiver_public_key) = 32)
    );

CREATE TABLE device_enrollments (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    form_factor TEXT NOT NULL CHECK (form_factor IN ('linux_headless', 'android_wireless')),
    code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at),
    redeemed_at TIMESTAMPTZ,
    device_id TEXT UNIQUE REFERENCES devices(id),
    CHECK ((redeemed_at IS NULL) = (device_id IS NULL))
);
CREATE INDEX device_enrollments_expiry_idx ON device_enrollments(expires_at);

CREATE TABLE device_enrollment_challenges (
    id UUID PRIMARY KEY,
    enrollment_id UUID NOT NULL REFERENCES device_enrollments(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL CHECK (octet_length(public_key) = 32),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);
CREATE INDEX device_enrollment_challenges_enrollment_idx
    ON device_enrollment_challenges(enrollment_id);

ALTER TABLE device_presence
    ADD COLUMN receiver_connection_id UUID,
    ADD COLUMN receiver_policy_version INTEGER CHECK (receiver_policy_version = 1),
    ADD COLUMN allowed_owner_scopes TEXT[] NOT NULL DEFAULT '{}'
        CHECK (allowed_owner_scopes <@ ARRAY['device.summary.read', 'file.read', 'file.create_no_clobber']::TEXT[]),
    ADD COLUMN receiver_readiness TEXT NOT NULL DEFAULT 'ready'
        CHECK (receiver_readiness IN ('ready', 'awaiting_confirmation', 'mobile_foreground_required', 'paused', 'isolated'));

ALTER TABLE device_endpoint_advertisements ADD COLUMN receiver_connection_id UUID;
