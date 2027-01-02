-- No backfill: already-issued credentials retain both of their original limits.
ALTER TABLE device_temporary_access
    ALTER COLUMN expires_at DROP NOT NULL,
    ALTER COLUMN max_uses DROP NOT NULL,
    ADD CONSTRAINT device_credential_lifetime CHECK (
        (expires_at IS NOT NULL AND max_uses IS NOT NULL) OR
        (expires_at IS NULL AND max_uses IS NULL AND kind = 'security_code'
            AND capabilities = '["device.connect"]'::jsonb)
    );
