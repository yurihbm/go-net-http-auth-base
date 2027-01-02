#!/bin/sh
# Runs a whole deploy or rollback, from the repository root.
# Usage: run.sh deploy|rollback
#
# TARGET                          deploy: commit of the image to publish
# CONFIRM, REVERT_DATABASE        rollback: "rollback", and "true" to also revert the migrations
# API_URL, DOKPLOY_URL, DOKPLOY_API_KEY, DOKPLOY_APPLICATION_ID, IMAGE_REPOSITORY
# MIGRATE_DATABASE_URL            the schema owner's connection
# GITHUB_REPOSITORY, GH_TOKEN     where releases are recorded (Deployments API)
# ENVIRONMENT                     GitHub environment, with its own history (default: production)
# RESET_DB, SEED_ADMIN_*          deploy: "true" empties the database first, then fills it
#                                 with postgres/seed.sql; refused on production
#
# The history needs the released commits, to read their migrations.
set -eu

mode=$1
scripts=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/release.XXXXXX")
release_id=
migrate_image=migrate/migrate:v4.20.1
postgres_image=postgres:18-alpine
environment=${ENVIRONMENT:-production}
reset=false

fail() {
	echo "run: $*" >&2
	exit 1
}

deployments="repos/$GITHUB_REPOSITORY/deployments"

# Newest first, each payload with the state of its last status. A release
# without a final "success" counts as failed.
list_releases() {
	gh api "$deployments?task=release&environment=$(jq -rn --arg e "$environment" '$e | @uri')&per_page=50" >"$work/deployments"
	jq -r '.[].id' "$work/deployments" | while read -r id; do
		gh api "$deployments/$id/statuses?per_page=1" | jq --argjson id "$id" '{id: $id, state: (.[0].state // "pending")}'
	done | jq -s . >"$work/states"
	jq --slurpfile states "$work/states" '[.[] as $d
		| ($d.payload | if type == "string" then fromjson else . end)
			+ {state: ($states[0][] | select(.id == $d.id) | .state)}]' "$work/deployments"
}

create_release() { # payload
	jq -n --argjson payload "$1" --arg environment "$environment" '{
		ref: $payload.to_commit, task: "release", environment: $environment, payload: $payload,
		required_contexts: [], auto_merge: false
	}' | gh api "$deployments" --input - | jq -r .id
}

# auto_inactive would mark the earlier successful releases as inactive.
finish_release() { # state
	jq -n --arg state "$1" '{state: $state, auto_inactive: false}' |
		gh api "$deployments/$release_id/statuses" --input - >/dev/null
}

cleanup() {
	code=$?
	if [ "$code" != 0 ] && [ -n "$release_id" ]; then
		finish_release failure || echo "run: could not record the failure" >&2
	fi
	rm -rf "$work"
	exit "$code"
}
trap cleanup EXIT

# Passes a cancellation on to the publish step, which has an image to restore,
# and waits for it. SIGTERM, because background jobs ignore SIGINT.
publisher=
cancel() {
	if [ -n "$publisher" ]; then
		kill "$publisher" 2>/dev/null || true
		wait "$publisher" || true
	fi
	exit 1
}
trap cancel INT TERM

publish() { # commit, commit to restore
	sh "$scripts/publish.sh" "$@" &
	publisher=$!
	wait "$publisher"
	publisher=
}

migrations_of() { # commit: sets $migrations
	migrations=$work/$1/postgres/migrations
	[ -d "$migrations" ] && return
	mkdir -p "$work/$1"
	git archive "$1" postgres/migrations >"$work/$1.tar"
	tar -x -f "$work/$1.tar" -C "$work/$1"
}

migrate() {
	docker run --rm --network host -v "$migrations:/migrations:ro" "$migrate_image" \
		-path /migrations -database "$MIGRATE_DATABASE_URL" "$@"
}

query() { # runs the SQL of the standard input as the schema owner
	docker run --rm -i --network host -e MIGRATE_DATABASE_URL -e SEED_ADMIN_EMAIL -e SEED_ADMIN_PASSWORD "$postgres_image" \
		sh -c 'exec psql -q -1 -v ON_ERROR_STOP=1 "$MIGRATE_DATABASE_URL"'
}

case $mode in
deploy) [ -n "${TARGET:-}" ] || fail "TARGET is empty" ;;
rollback) [ "${CONFIRM:-}" = rollback ] || fail "type 'rollback' to confirm" ;;
*) fail "usage: run.sh deploy|rollback" ;;
esac

if [ "$mode" = deploy ] && [ "${RESET_DB:-}" = true ]; then
	case $(printf '%s' "$environment" | tr '[:upper:]' '[:lower:]') in
	production | prod) fail "RESET_DB would erase the production database" ;;
	esac
	reset=true
fi

export MIGRATE_DATABASE_URL SEED_ADMIN_EMAIL SEED_ADMIN_PASSWORD
records=$(list_releases)
running=$(sh "$scripts/running.sh")

if [ "$mode" = deploy ]; then
	migrations_of "$TARGET"
else
	# any commit's files will do to read the version
	migrations_of HEAD
fi
docker pull -q "$migrate_image" >/dev/null
if [ "$reset" = true ]; then
	# the database is about to be emptied, whatever state it is in
	version_exit=1
	version_output="error: no migration"
else
	version_exit=0
	version_output=$(migrate version 2>&1) || version_exit=$?
fi
files_version=$(find "$migrations" -name '*.up.sql' | sed 's#.*/##; s/_.*//' | sort | tail -n 1)

decision=$(RECORDS=$records TARGET=${TARGET:-} RUNNING=$running FILES_VERSION=$files_version \
	VERSION_OUTPUT=$version_output VERSION_EXIT=$version_exit REVERT_DATABASE=${REVERT_DATABASE:-false} \
	sh "$scripts/release.sh" "$mode")

if [ "$reset" = false ] && [ "$(printf '%s' "$decision" | jq -r .action)" = none ]; then
	echo "run: ${TARGET:-} is already running, nothing to do"
	exit 0
fi

payload=$(printf '%s' "$decision" | jq -c .payload)
needs_migration=$(printf '%s' "$decision" | jq -r .migrate)
from=$(printf '%s' "$payload" | jq -r .from_commit)
to=$(printf '%s' "$payload" | jq -r .to_commit)
echo "run: $payload"
release_id=$(create_release "$payload")

if [ "$mode" = deploy ]; then
	if [ "$reset" = true ]; then
		docker pull -q "$postgres_image" >/dev/null
		query <"$scripts/reset.sql"
		echo "run: database emptied"
	fi
	if [ "$needs_migration" = true ]; then
		migrate up
	fi
	if [ "$reset" = true ] && git cat-file -e "$to:postgres/seed.sql" 2>/dev/null; then
		git show "$to:postgres/seed.sql" >"$work/seed.sql"
		query <"$work/seed.sql"
		echo "run: database seeded"
	fi
	# after a reset the application restarts even on the same commit
	REDEPLOY=$reset publish "$to" "$from"
else
	publish "$to" "$running"
	if [ "$needs_migration" = true ]; then
		migrations_of "$from" # it has the down files
		migrate goto "$(printf '%s' "$payload" | jq -r .schema_after)"
	fi
fi

finish_release success
echo "run: $mode finished"
