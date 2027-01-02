-- Runtime encryption material is generated once and retained by PostgreSQL.
-- Access to this table must be limited to the control-plane database role.
CREATE TABLE runtime_secrets (
    name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 80),
    secret BYTEA NOT NULL CHECK (octet_length(secret) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
