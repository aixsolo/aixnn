-- Reusable security codes and explicit invitations share the existing proof-authenticated handshake.
ALTER TABLE device_temporary_access DROP CONSTRAINT device_temporary_access_kind_check;
ALTER TABLE device_temporary_access ADD CONSTRAINT device_temporary_access_kind_check CHECK (kind IN ('password','one_time_code','security_code','invitation'));
ALTER TABLE device_temporary_access DROP CONSTRAINT device_temporary_access_max_uses_check;
ALTER TABLE device_temporary_access ADD CONSTRAINT device_temporary_access_max_uses_check CHECK (max_uses > 0 AND max_uses <= 1000000);
CREATE UNIQUE INDEX device_security_code_active_idx ON device_temporary_access(device_id) WHERE kind='security_code' AND revoked_at IS NULL;
