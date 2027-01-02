-- Direct candidates and public endpoint certificates are short-lived control
-- metadata.  They are never inferred from a caller request and never become
-- a general address-book API.
CREATE TABLE device_endpoint_advertisements (
    device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    candidate TEXT NOT NULL CHECK (length(candidate) BETWEEN 7 AND 512),
    certificate_der_b64 TEXT NOT NULL CHECK (length(certificate_der_b64) BETWEEN 64 AND 32768),
    certificate_fingerprint CHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX device_endpoint_advertisements_expiry_idx ON device_endpoint_advertisements(expires_at);
