-- One-time confirmations are never eligible for passwordless access or renewal.
CREATE TABLE primary_invitation_confirmations (
    session_id uuid PRIMARY KEY REFERENCES direct_ctun_sessions(id) ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    generation bigint NOT NULL,
    source_id text NOT NULL,
    source_epoch bigint NOT NULL,
    target_epoch bigint NOT NULL,
    deadline timestamptz NOT NULL,
    accepted boolean
);
CREATE INDEX primary_invitation_pending ON primary_invitation_confirmations(account_id, deadline)
    WHERE accepted IS NULL;

CREATE VIEW live_primary_invitations AS
SELECT c.*, s.display_name AS source_name, t.id AS target_id, t.display_name AS target_name,
       d.capability, d.primary_requested_tool AS tool
FROM primary_invitation_confirmations c
JOIN direct_ctun_sessions d ON d.id=c.session_id
JOIN account_primary_devices p ON p.account_id=c.account_id AND p.generation=c.generation
JOIN devices a ON a.id=p.device_id AND a.installation_epoch=p.device_epoch
JOIN devices s ON s.id=c.source_id AND s.installation_epoch=c.source_epoch
JOIN devices t ON t.id=d.device_id AND t.installation_epoch=c.target_epoch
WHERE d.revoked_at IS NULL AND d.expires_at>clock_timestamp() AND c.deadline>clock_timestamp()
  AND a.owner_account_id=c.account_id AND s.owner_account_id=c.account_id AND t.owner_account_id=c.account_id
  AND a.status='active' AND s.status='active' AND t.status='active' AND a.form_factor='desktop';
