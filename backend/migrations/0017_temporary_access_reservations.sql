-- A direct temporary connection reserves a use while waiting for target
-- confirmation.  The reservation is committed to `uses` only after ACK;
-- failed/expired offers release it without consuming the credential.
ALTER TABLE device_temporary_access
    ADD COLUMN reserved_uses INTEGER NOT NULL DEFAULT 0 CHECK (reserved_uses >= 0);

ALTER TABLE device_temporary_access
    ADD CONSTRAINT temporary_access_reserved_within_limit
    CHECK (uses + reserved_uses <= max_uses);
