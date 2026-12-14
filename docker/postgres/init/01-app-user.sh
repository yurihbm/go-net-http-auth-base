#!/bin/sh
# Creates the API's login role, a member of app_runtime (ADR-019). The postgres
# image runs this once, when the data volume is initialized; `make db-app-user`
# runs it on an existing dev volume. It is idempotent.
set -eu

: "${APP_DB_USER:?APP_DB_USER is required}"
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 \
	--username "$POSTGRES_USER" \
	--dbname "$POSTGRES_DB" \
	-v app_user="$APP_DB_USER" \
	-v app_password="$APP_DB_PASSWORD" <<'SQL'
SELECT 'CREATE ROLE app_runtime NOLOGIN NOBYPASSRLS'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_runtime')
\gexec

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L IN ROLE app_runtime', :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'app_user')
\gexec
SQL
