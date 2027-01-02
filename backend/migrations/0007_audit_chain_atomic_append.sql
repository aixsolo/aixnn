-- Keep the chain append inside one database statement.  This avoids holding a
-- row lock across application awaits and gives PostgreSQL the transaction
-- boundary for "read head -> append event -> advance head".
CREATE EXTENSION IF NOT EXISTS pgcrypto;
