-- Only the latest mailbox challenge for an account can change its primary.
CREATE TABLE primary_device_recovery (
    account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    email text NOT NULL,
    device_id text NOT NULL,
    device_epoch bigint NOT NULL,
    previous_id text NOT NULL,
    generation bigint NOT NULL,
    code_hash text NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL
);
