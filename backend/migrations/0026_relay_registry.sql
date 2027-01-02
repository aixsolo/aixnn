CREATE TABLE relay_registry_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    managed_enabled BOOLEAN NOT NULL DEFAULT FALSE
);
INSERT INTO relay_registry_settings(singleton,managed_enabled) VALUES(TRUE,FALSE);
CREATE TABLE relay_servers (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    region TEXT NOT NULL CHECK (length(region) <= 80),
    udp_address TEXT NOT NULL UNIQUE CHECK (length(udp_address) BETWEEN 3 AND 128),
    wss_url TEXT CHECK (length(wss_url) <= 2048),
    priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 1000000),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    key_ref TEXT NOT NULL CHECK (length(key_ref) BETWEEN 1 AND 80),
    version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE relay_assignments (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    relay_node_id UUID NOT NULL REFERENCES relay_servers(id) ON DELETE CASCADE,
    relay_route TEXT NOT NULL CHECK (length(relay_route) BETWEEN 16 AND 256),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(device_id,relay_route),
    UNIQUE(relay_node_id,relay_route)
);
CREATE INDEX relay_assignments_expiry ON relay_assignments(expires_at);
CREATE INDEX relay_assignments_node_expiry ON relay_assignments(relay_node_id,expires_at);
ALTER TABLE device_endpoint_advertisements ADD COLUMN relay_node_id UUID REFERENCES relay_servers(id) ON DELETE SET NULL;
