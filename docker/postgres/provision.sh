#!/bin/sh
# Creates one app's database and roles on a PostgreSQL server shared by several
# apps (ADR-013). It connects as the server's superuser through
# DB_SUPERUSER_URL, or through the local socket when run on the server;
# `make db-provision` runs it against a remote server (docs/DEPLOY.md). It is
# idempotent and never changes the password of an existing role.
set -eu

: "${DB_NAME:?DB_NAME is required}"
: "${DB_OWNER_USER:?DB_OWNER_USER is required}"
: "${DB_OWNER_PASSWORD:?DB_OWNER_PASSWORD is required}"
: "${DB_APP_USER:?DB_APP_USER is required}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD is required}"

if [ "$DB_OWNER_USER" = "$DB_APP_USER" ]; then
	echo "DB_OWNER_USER and DB_APP_USER must be different roles" >&2
	exit 1
fi

connection=${DB_SUPERUSER_URL:-"user=${POSTGRES_USER:-postgres} dbname=postgres"}

run_psql() {
	psql -v ON_ERROR_STOP=1 \
		--dbname "$connection" \
		-v db="$DB_NAME" \
		-v owner="$DB_OWNER_USER" \
		-v app_user="$DB_APP_USER" \
		"$@"
}

# Refuse before changing anything: reusing another app's role or database would
# give one app access to the other's data.
problems=$(
	run_psql -tA <<'SQL'
SELECT format('role %s must not be a superuser, create roles or databases, replicate or bypass row-level security', rolname)
FROM pg_roles
WHERE rolname IN (:'owner', :'app_user')
	AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls);

SELECT format('role %s is a member of %s', m.rolname, r.rolname)
FROM pg_auth_members a
JOIN pg_roles m ON m.oid = a.member
JOIN pg_roles r ON r.oid = a.roleid
WHERE m.rolname = :'owner' OR (m.rolname = :'app_user' AND r.rolname <> 'app_runtime');

SELECT format('database %s is owned by another role', datname)
FROM pg_database
WHERE datname = :'db' AND pg_get_userbyid(datdba) <> :'owner';

SELECT format('role %s already has access to another database (%s)', r.rolname, d.datname)
FROM pg_roles r
JOIN pg_database d ON d.datname <> :'db'
	AND (d.datdba = r.oid OR EXISTS (SELECT FROM aclexplode(d.datacl) a WHERE a.grantee = r.oid))
WHERE r.rolname IN (:'owner', :'app_user') AND NOT r.rolsuper;
SQL
)
if [ -n "$problems" ]; then
	echo "$problems" >&2
	exit 1
fi

# app_runtime is created here because the owner cannot create roles, and its
# members get CONNECT one by one: it is shared by every app on the server.
# The passwords are read from the environment, never passed in the arguments of
# psql, and no statement is logged.
run_psql <<'SQL'
\getenv owner_password DB_OWNER_PASSWORD
\getenv app_password DB_APP_PASSWORD
SET log_statement = 'none';
SET log_min_error_statement = 'panic';

SELECT 'CREATE ROLE app_runtime NOLOGIN NOBYPASSRLS'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_runtime')
\gexec

SELECT format('CREATE ROLE %I LOGIN CONNECTION LIMIT 5 PASSWORD %L', :'owner', :'owner_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'owner')
\gexec

SELECT format('CREATE ROLE %I LOGIN CONNECTION LIMIT 40 PASSWORD %L', :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'app_user')
\gexec

GRANT app_runtime TO :"app_user";

SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'owner')
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'db')
\gexec

REVOKE ALL ON DATABASE postgres, template1, :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO :"app_user";
SQL
