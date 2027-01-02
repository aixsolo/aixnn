-- Temporary, account-authorized IPv4 overlay networks. Addresses are assigned
-- by the server, never supplied by a device or by a browser request.
CREATE TABLE virtual_lans (
    id UUID PRIMARY KEY,
    owner_account_id UUID NOT NULL REFERENCES accounts(id),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    cidr TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE virtual_lan_members (
    network_id UUID NOT NULL REFERENCES virtual_lans(id) ON DELETE CASCADE,
    account_id UUID NOT NULL REFERENCES accounts(id),
    status TEXT NOT NULL CHECK (status IN ('invited','accepted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    accepted_at TIMESTAMPTZ,
    PRIMARY KEY (network_id, account_id)
);
CREATE TABLE virtual_lan_devices (
    network_id UUID NOT NULL REFERENCES virtual_lans(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(id),
    account_id UUID NOT NULL REFERENCES accounts(id),
    virtual_ip TEXT NOT NULL,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (network_id, device_id),
    UNIQUE (network_id, virtual_ip),
    FOREIGN KEY (network_id, account_id)
      REFERENCES virtual_lan_members(network_id, account_id) ON DELETE CASCADE
);
CREATE INDEX virtual_lan_devices_account_idx ON virtual_lan_devices(account_id, network_id);
