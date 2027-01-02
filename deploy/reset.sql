-- Empties the database of a throwaway environment before its migrations run
-- again (RESET_DB, docs/DEPLOY.md). Run as the schema owner.
DROP SCHEMA public CASCADE;
CREATE SCHEMA public;
