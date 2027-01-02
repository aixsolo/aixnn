-- Retire AgentMesh endpoints, teams, and pairing codes while preserving
-- historical migration 0028_agent_mesh_endpoints.sql for existing databases.
DROP TABLE IF EXISTS agent_mesh_teams;
DROP TABLE IF EXISTS agent_mesh_endpoints;
DROP TABLE IF EXISTS agent_mesh_pairing_codes;

-- Revoke any historical access grants that still carry retired AgentMesh scopes.
UPDATE access_grants
   SET revoked_at = COALESCE(revoked_at, now())
 WHERE revoked_at IS NULL
   AND capabilities ?| ARRAY['device.summary.read', 'file.read', 'file.create_no_clobber'];
