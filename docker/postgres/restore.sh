#!/bin/sh
# Loads a decrypted dump into a provisioned database, as its owner, and gives the
# API its privileges back (restore-grants.sql). db-restore.sh runs it.
# Usage: restore.sh <dump.gz>
#
# Everything happens in one transaction, which also records the dump in the
# database's comment: running it again does nothing, and a database is never
# left half restored.
set -eu

: "${SUPERUSER_DATABASE_URL:?SUPERUSER_DATABASE_URL is required}"
: "${DB_NAME:?DB_NAME is required}"
: "${DB_OWNER:?DB_OWNER is required}"

dump=$1
scripts=$(dirname "$0")
marker="restored from sha256:$(sha256sum "$dump" | cut -d ' ' -f 1)"

run_psql() {
	psql -q -v ON_ERROR_STOP=1 --dbname "$SUPERUSER_DATABASE_URL" \
		-v db="$DB_NAME" -v owner="$DB_OWNER" -v marker="$marker" "$@"
}

state=$(
	run_psql -tA <<'SQL'
\connect :"db"
SELECT CASE
	WHEN shobj_description(d.oid, 'pg_database') = :'marker' THEN 'restored'
	WHEN EXISTS (
		SELECT FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
	) THEN 'not empty'
	ELSE 'empty'
END
FROM pg_database d
WHERE d.datname = :'db';
SQL
)
case $state in
restored)
	echo "db-restore: this backup is already restored in $DB_NAME, nothing to do"
	exit 0
	;;
empty) ;;
*)
	echo "db-restore: database $DB_NAME is not empty: restore into a new one" >&2
	exit 1
	;;
esac

# Written to files first: a failure here must not commit a partial restore.
gunzip -c "$dump" >/tmp/backup.dump
pg_restore --no-owner --no-acl -f /tmp/restore.sql /tmp/backup.dump
cp "$scripts/restore-grants.sql" /tmp/restore-grants.sql

# The dump empties search_path, which restore-grants.sql relies on.
run_psql >/dev/null <<'SQL'
\connect :"db"
BEGIN;
SET ROLE :"owner";
\i /tmp/restore.sql
RESET search_path;
\i /tmp/restore-grants.sql
COMMENT ON DATABASE :"db" IS :'marker';
COMMIT;
SQL
echo "db-restore: restored into $DB_NAME"
