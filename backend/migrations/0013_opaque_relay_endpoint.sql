-- Relay metadata is native-only session routing information.  It is never
-- returned to browser-facing discovery and is bounded by the endpoint TTL.
ALTER TABLE device_endpoint_advertisements
    ADD COLUMN relay_candidate TEXT,
    ADD COLUMN relay_route TEXT;

ALTER TABLE device_endpoint_advertisements
    ADD CONSTRAINT device_endpoint_advertisements_relay_pair
    CHECK ((relay_candidate IS NULL) = (relay_route IS NULL));

ALTER TABLE device_endpoint_advertisements
    ADD CONSTRAINT device_endpoint_advertisements_relay_route_length
    CHECK (relay_route IS NULL OR (char_length(relay_route) BETWEEN 16 AND 256));
