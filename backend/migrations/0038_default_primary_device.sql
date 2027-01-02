-- New registrations identify standard native clients via the canonical platform and
-- desktop form factor (including the full Android/iOS app). Pre-tag CLI versions
-- did not report a platform, but legacy rows could later acquire one via HTTP
-- presence while the database still rejected the WSS relabel to headless_cli.
-- For those older desktop OS rows, require a WSS observation after that fix;
-- tag-aware CLI clients are relabeled before their WSS presence is recorded.
-- This is conservative compatibility metadata, not client attestation.
CREATE VIEW primary_device_default_candidates AS
SELECT d.owner_account_id AS account_id, d.id AS device_id, d.installation_epoch AS device_epoch,
       d.claimed_at
FROM devices d
WHERE d.status = 'active' AND d.owner_account_id IS NOT NULL AND d.form_factor = 'desktop'
  AND (
      d.platform IN ('android', 'ios')
      OR (d.platform IN ('windows', 'macos', 'linux') AND EXISTS (
          SELECT 1 FROM _sqlx_migrations m
          WHERE m.version = 35 AND m.success AND (
              d.created_at >= m.installed_on OR EXISTS (
                  SELECT 1 FROM device_presence p
                  WHERE p.device_id = d.id AND p.receiver_connection_id IS NOT NULL
                    AND p.updated_at >= m.installed_on
              )
          )
      ))
  );

-- claimed_at is the start of the current owner binding, not installation age:
-- accepting a transfer resets it and unbinding clears it. Do not guess when
-- historical ownership time is absent. A prior selection is authoritative even
-- when its device is unavailable or its installation epoch has changed.
INSERT INTO account_primary_devices (account_id, device_id, device_epoch, generation)
SELECT DISTINCT ON (d.account_id) d.account_id, d.device_id, d.device_epoch, 1
FROM primary_device_default_candidates d
WHERE d.claimed_at IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM account_primary_devices p WHERE p.account_id = d.account_id)
ORDER BY d.account_id, d.claimed_at, d.device_id
ON CONFLICT (account_id) DO NOTHING;
