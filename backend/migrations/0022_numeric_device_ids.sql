-- Accept short numeric identities while retaining existing device identities.
ALTER TABLE devices DROP CONSTRAINT devices_id_check;
ALTER TABLE devices ADD CONSTRAINT devices_id_check
    CHECK (id ~ '^[0-9]{6,9}$' OR id ~ '^AX-[A-Za-z0-9_-]{6,120}$');
