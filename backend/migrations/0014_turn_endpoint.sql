-- TURN relay candidates are routing metadata only. TURN credentials remain
-- short-lived native memory and are never persisted in endpoint inventory.
ALTER TABLE device_endpoint_advertisements
    ADD COLUMN turn_candidate TEXT;
