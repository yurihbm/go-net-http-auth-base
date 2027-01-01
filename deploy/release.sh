#!/bin/sh
# Decides what a deploy or a rollback does, without touching anything.
# Usage: release.sh deploy|rollback
#
# RECORDS          release records, newest first: [{type,state,from_commit,to_commit,schema_before,schema_after}]
# RUNNING          commit the application answers with, empty when it does not answer
# VERSION_OUTPUT   what `migrate version` printed, and VERSION_EXIT its exit code
# TARGET           deploy: commit to publish
# FILES_VERSION    deploy: last migration of the target commit
# REVERT_DATABASE  rollback: "true" to also revert the migrations
#
# Prints {"action":"release"|"none","migrate":bool,"payload":{...}}.
set -eu

fail() {
	echo "release: $*" >&2
	exit 1
}

case $VERSION_OUTPUT in
*"(dirty)"*) fail "the database is dirty ($VERSION_OUTPUT): fix it and run 'migrate force' before anything else" ;;
"error: no migration") current=null ;;
*)
	[ "$VERSION_EXIT" = 0 ] || fail "cannot read the schema version: $VERSION_OUTPUT"
	current=$VERSION_OUTPUT
	;;
esac

case $1 in
deploy)
	files=$(printf '%s' "$FILES_VERSION" | sed 's/^0*//')
	[ "${files:-0}" -ge "$([ "$current" = null ] && echo 0 || echo "$current")" ] ||
		fail "the migration files (${files:-none}) are behind the database ($current)"
	jq -n --argjson records "$RECORDS" --arg target "$TARGET" --arg running "$RUNNING" \
		--argjson current "$current" --argjson files "${files:-null}" '
		([$records[] | select(.state == "success")][0]) as $last
		| {
			action: (if $running == $target then "none" else "release" end),
			migrate: (($files // 0) > ($current // 0)),
			payload: {
				type: "deploy",
				from_commit: (if $running != "" then $running else $last.to_commit // "" end),
				to_commit: $target,
				schema_before: $last.schema_after,
				schema_after: $files
			}
		}'
	;;
rollback)
	jq -n --argjson records "$RECORDS" --arg running "$RUNNING" \
		--argjson current "$current" --arg revert "$REVERT_DATABASE" '
		def refuse(reason): "release: \(reason)\n" | halt_error(1);
		($records | map(.type == "deploy") | index(true)) as $index
		| if $index == null then refuse("no release to roll back") else . end
		| $records[$index] as $deploy
		| if $deploy.from_commit == "" then refuse("the first deploy has no previous version") else . end
		| if any($records[:$index][]; .state == "success") then refuse("the last release is already rolled back") else . end
		| if $running != "" and $running != $deploy.from_commit and $running != $deploy.to_commit
			then refuse("\($running) is running, which is neither side of the last release") else . end
		| ($revert == "true") as $revert
		| if $revert and $deploy.schema_before == $deploy.schema_after then refuse("the last release did not change the schema") else . end
		| if $revert and $deploy.schema_before == null then refuse("there is no previous schema to revert to") else . end
		| {
			action: "release",
			migrate: ($revert and ($current // 0) > $deploy.schema_before),
			payload: {
				type: "rollback",
				from_commit: $deploy.to_commit,
				to_commit: $deploy.from_commit,
				schema_before: $current,
				schema_after: (if $revert then $deploy.schema_before else $current end)
			}
		}'
	;;
*) fail "usage: release.sh deploy|rollback" ;;
esac
