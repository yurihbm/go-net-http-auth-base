-- Puts back the privileges of the API after restoring a dump taken without them
-- (pg_dump --no-owner --no-acl, as Dokploy's backups are). Run it connected as
-- the schema owner, on the restored database (docs/DEPLOY.md). It repeats what
-- the migrations grant to app_runtime; postgres/restore_test.go compares a
-- restored database with a migrated one.

GRANT USAGE ON SCHEMA public TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_runtime;

-- SECURITY DEFINER functions bypass row-level security: only app_runtime may
-- call them.
SELECT format(statement, oid::regprocedure)
FROM pg_proc,
    (VALUES ('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC'),
            ('GRANT EXECUTE ON FUNCTION %s TO app_runtime')) AS statements (statement)
WHERE pronamespace = 'public'::regnamespace
    AND prosecdef
    AND proowner = current_user::regrole
\gexec
