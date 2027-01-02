-- A code issued by a specific target installation is independent of primary-device approval.
-- Older rows lack that proof; do not backfill them from the device's current installation.
ALTER TABLE device_temporary_access
    ADD COLUMN issuer_installation_epoch BIGINT,
    ADD CONSTRAINT temporary_access_issuer_epoch_kind_check
        CHECK (issuer_installation_epoch IS NULL OR kind IN ('security_code','password','one_time_code'));
