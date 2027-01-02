-- A single endpoint certificate may be reachable through several local/LAN
-- interfaces. Keep the legacy candidate column for old rows and clients;
-- new publishers write the complete ordered candidate set.
ALTER TABLE device_endpoint_advertisements
    ADD COLUMN candidates TEXT[] NOT NULL DEFAULT '{}';

UPDATE device_endpoint_advertisements
SET candidates = ARRAY[candidate]
WHERE cardinality(candidates) = 0;

ALTER TABLE device_endpoint_advertisements
    ADD CONSTRAINT device_endpoint_advertisements_candidates_count
    CHECK (cardinality(candidates) BETWEEN 1 AND 16);
