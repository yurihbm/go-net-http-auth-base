#!/bin/sh
# Restores an encrypted backup (Dokploy's or the workflows') into a new database
# of a remote server; `make db-restore` runs it on your computer (docs/DEPLOY.md).
# Usage: db-restore.sh <env file> <backup file ending in .bin>
#
# The env file is the one of `make db-provision` plus BACKUP_PASSWORD. Only
# Docker is needed. The decrypted dump is removed on exit.
set -eu

env_file=$1
backup=$2
scripts=$(cd "$(dirname "$0")" && pwd)
postgres_image=postgres:18-alpine
rclone_image=rclone/rclone:1.76.1

fail() {
	echo "db-restore: $*" >&2
	exit 1
}

for name in SUPERUSER_DATABASE_URL BACKUP_PASSWORD; do
	grep -q "^$name=." "$env_file" || fail "$env_file must set $name"
done
[ -f "$backup" ] || fail "no such file: $backup"
case $backup in
*.bin) ;;
*) fail "$backup is not an encrypted backup: its name ends in .bin" ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/db-restore.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
mkdir "$work/encrypted"
cp "$backup" "$work/encrypted/backup.gz.bin"

# Decrypting comes first: a wrong password leaves the server untouched.
# shellcheck disable=SC2016 # expanded inside the container
docker run --rm --network none --user "$(id -u):$(id -g)" -e RCLONE_CONFIG=/dev/null --env-file "$env_file" \
	-v "$work:/work" --entrypoint sh "$rclone_image" -c '
		RCLONE_CRYPT_PASSWORD="$(rclone obscure "$BACKUP_PASSWORD")" RCLONE_CRYPT_REMOTE=/work/encrypted \
			RCLONE_CRYPT_FILENAME_ENCRYPTION=off exec rclone copyto :crypt:backup.gz /work/backup.gz' ||
	fail "cannot decrypt $backup: check BACKUP_PASSWORD"

docker run --rm -i --env-file "$env_file" "$postgres_image" sh -s <"$scripts/provision.sh"
docker run --rm --env-file "$env_file" -v "$work:/work:ro" -v "$scripts:/scripts:ro" \
	"$postgres_image" sh /scripts/restore.sh /work/backup.gz
