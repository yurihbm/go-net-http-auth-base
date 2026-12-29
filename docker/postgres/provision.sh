#!/bin/sh
# Creates one app's database and roles on a PostgreSQL server shared by several
# apps (ADR-021). It runs inside the server's container, as its superuser over
# the local socket; `make db-provision` does it. It is idempotent and never
# changes the password of an existing role.
set -eu

: "${DB_NAME:?DB_NAME is required}"
: "${DB_OWNER:?DB_OWNER is required}"
: "${DB_OWNER_PASSWORD:?DB_OWNER_PASSWORD is required}"
: "${APP_DB_USER:?APP_DB_USER is required}"
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD is required}"

if [ "$DB_OWNER" = "$APP_DB_USER" ]; then
	echo "DB_OWNER and APP_DB_USER must be different roles" >&2
	exit 1
fi

run_psql() {
	psql -v ON_ERROR_STOP=1 \
		--username "${POSTGRES_USER:-postgres}" \
		--dbname postgres \
		-v db="$DB_NAME" \
		-v owner="$DB_OWNER" \
		-v owner_password="$DB_OWNER_PASSWORD" \
		-v app_user="$APP_DB_USER" \
		-v app_password="$APP_DB_PASSWORD" \
		"$@"
}

# Refuse before changing anything: reusing another app's role or database would
# give one app access to the other's data.
problems=$(
	run_psql -tA <<'SQL'
SELECT format('role %s must not be a superuser, create roles or bypass row-level security', rolname)
FROM pg_roles
WHERE rolname IN (:'owner', :'app_user') AND (rolsuper OR rolcreaterole OR rolbypassrls);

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
run_psql <<'SQL'
SELECT 'CREATE ROLE app_runtime NOLOGIN NOBYPASSRLS'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_runtime')
\gexec

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'owner', :'owner_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'owner')
\gexec

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'app_user')
\gexec

GRANT app_runtime TO :"app_user";

SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'owner')
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'db')
\gexec

REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO :"app_user";
SQL
