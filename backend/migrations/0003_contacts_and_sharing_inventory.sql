-- Contacts are an address-book convenience only.  They are intentionally
-- separate from access_grants: accepting a contact request never grants a
-- device capability.
CREATE TABLE contact_invitations (
    id UUID PRIMARY KEY,
    inviter_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    invitee_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','declined','cancelled','blocked','expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (inviter_account_id <> invitee_account_id)
);
CREATE UNIQUE INDEX contact_invitations_one_pending_idx
    ON contact_invitations(inviter_account_id, invitee_account_id) WHERE status = 'pending';
CREATE INDEX contact_invitations_invitee_idx ON contact_invitations(invitee_account_id, created_at DESC);

-- A relationship has one row per account so notes and groups remain private
-- to the person who wrote them.
CREATE TABLE contacts (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    contact_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    note TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    group_name TEXT NOT NULL DEFAULT '' CHECK (length(group_name) <= 80),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, contact_account_id),
    CHECK (account_id <> contact_account_id)
);
CREATE INDEX contacts_account_group_idx ON contacts(account_id, group_name, created_at DESC);

-- Blocks are directional.  Blocking removes both address-book entries and
-- prevents a new invite in either direction until explicitly unblocked.
CREATE TABLE contact_blocks (
    blocker_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    blocked_account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (blocker_account_id, blocked_account_id),
    CHECK (blocker_account_id <> blocked_account_id)
);
