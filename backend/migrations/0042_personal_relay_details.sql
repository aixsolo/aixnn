ALTER TABLE relay_servers
    ADD COLUMN personal_environment jsonb,
    ADD COLUMN personal_latency_ms integer;
