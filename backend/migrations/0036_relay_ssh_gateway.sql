-- Allow each managed opaque relay node to optionally host an offloaded MagicDNS
-- TCP SSH gateway and WebSSH bridge so terminal data bypasses the control plane.
ALTER TABLE relay_servers
    ADD COLUMN ssh_gateway_host TEXT CHECK (ssh_gateway_host IS NULL OR length(ssh_gateway_host) BETWEEN 1 AND 253),
    ADD COLUMN ssh_gateway_port INTEGER CHECK (ssh_gateway_port IS NULL OR (ssh_gateway_port BETWEEN 1 AND 65535));
