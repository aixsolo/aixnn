ALTER TABLE sessions ADD COLUMN interactive_authenticated_at timestamptz;
ALTER TABLE devices ADD COLUMN installation_epoch bigint NOT NULL DEFAULT 1;

-- Ownership and proof changes must never resurrect a prior installation's consent.
-- transfer_pending temporarily freezes the device; cancel/expiry does not change ownership.
CREATE FUNCTION aixnn_bump_installation_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.owner_account_id IS DISTINCT FROM NEW.owner_account_id
       OR OLD.install_proof_hash IS DISTINCT FROM NEW.install_proof_hash
       OR (NEW.status NOT IN ('active', 'transfer_pending') AND OLD.status IS DISTINCT FROM NEW.status) THEN
        NEW.installation_epoch := OLD.installation_epoch + 1;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER device_installation_epoch BEFORE UPDATE ON devices
FOR EACH ROW EXECUTE FUNCTION aixnn_bump_installation_epoch();

-- Keep the choice even if the installation is unbound, rotated or no longer eligible.
CREATE TABLE account_primary_devices (
    account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    device_id text NOT NULL,
    device_epoch bigint NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0)
);

CREATE TABLE primary_device_requests (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    source_device_id text NOT NULL,
    source_epoch bigint NOT NULL,
    target_device_id text NOT NULL,
    target_epoch bigint NOT NULL,
    generation bigint NOT NULL,
    capability text NOT NULL,
    requested_tool text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    CHECK (source_device_id <> target_device_id),
    CHECK ((state = 'approved') = (expires_at IS NULL))
);
CREATE INDEX primary_device_requests_scope_idx ON primary_device_requests
    (account_id, generation, source_device_id, target_device_id, capability, requested_tool, created_at DESC);

ALTER TABLE direct_ctun_sessions
    ADD COLUMN controller_account_id uuid,
    ADD COLUMN controller_device_id text,
    ADD COLUMN controller_epoch bigint,
    ADD COLUMN controlled_epoch bigint,
    ADD COLUMN primary_generation bigint,
    ADD COLUMN primary_request_id uuid,
    ADD COLUMN primary_requested_tool text;
CREATE INDEX direct_ctun_sessions_controller_idx ON direct_ctun_sessions (controller_account_id)
    WHERE revoked_at IS NULL AND controller_account_id IS NOT NULL;
CREATE INDEX direct_ctun_sessions_primary_request_idx ON direct_ctun_sessions (primary_request_id)
    WHERE revoked_at IS NULL AND primary_request_id IS NOT NULL;

-- Legacy temporary sessions did not store the authenticated actor. Their ownership class
-- cannot be reconstructed from a shared credential; re-admit them under the new policy.
UPDATE direct_ctun_sessions s SET revoked_at=now()
WHERE s.revoked_at IS NULL AND s.expires_at>now() AND (
    s.temporary_access_id IS NOT NULL OR EXISTS (
        SELECT 1 FROM access_grants g JOIN devices d ON d.id=g.device_id
        WHERE g.id=s.access_grant_id AND g.subject_account_id=d.owner_account_id
    )
);
