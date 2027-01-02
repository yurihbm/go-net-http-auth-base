#!/bin/sh
# Publishes an image on Dokploy and waits until the application answers with it.
# Only the HTTP status is read from Dokploy; the application itself confirms.
# Usage: publish.sh <commit> [commit of the image to restore on failure]
#
# API_URL, DOKPLOY_URL, DOKPLOY_API_KEY, DOKPLOY_APPLICATION_ID, IMAGE_REPOSITORY
# REDEPLOY  "true" publishes even when the commit is already running
set -eu

target=$1
previous=${2:-}
wait_seconds=${WAIT_SECONDS:-300}
delay=${RETRY_DELAY:-5}
settle=${SETTLE_SECONDS:-30}

dokploy() { # route body
	curl -sS --fail --max-time 60 -o /dev/null \
		-H "x-api-key: $DOKPLOY_API_KEY" -H 'Content-Type: application/json' \
		--data "$2" "$DOKPLOY_URL/api/$1"
}

set_image() { # commit
	dokploy application.saveDockerProvider "$(jq -n --arg id "$DOKPLOY_APPLICATION_ID" --arg image "$IMAGE_REPOSITORY:$1" \
		'{applicationId: $id, dockerImage: $image, username: null, password: null, registryUrl: null}')"
}

confirm() { # extra curl options
	exec curl -s --fail --max-time 5 -o /dev/null "$@" "$API_URL/ready?commit=$target"
}

if [ "${REDEPLOY:-false}" != true ] && [ "$(sh "$(dirname "$0")/running.sh")" = "$target" ]; then
	echo "publish: $target is already running"
	exit 0
fi

# A trap only runs between commands: waiting on a background job lets a
# cancelled run restore the image at once instead of after the wait.
job=
interruptible() {
	"$@" &
	job=$!
	wait "$job"
}
trap '[ -z "$job" ] || kill "$job" 2>/dev/null; exit 1' INT TERM

set_image "$target"

restore() {
	code=$?
	if [ "$code" != 0 ] && [ -n "$previous" ]; then
		echo "publish: restoring the image of $previous" >&2
		set_image "$previous" || echo "publish: could not restore it, set the image by hand" >&2
	fi
	exit "$code"
}
trap restore EXIT

dokploy application.deploy "$(jq -n --arg id "$DOKPLOY_APPLICATION_ID" --arg title "$target" \
	'{applicationId: $id, title: $title}')"

echo "publish: waiting for $target"
interruptible confirm --retry $((wait_seconds / delay)) --retry-delay "$delay" --retry-all-errors --retry-max-time "$wait_seconds" ||
	{ echo "publish: $target did not answer on /ready within ${wait_seconds}s" >&2; exit 1; }
interruptible sleep "$settle"
interruptible confirm || { echo "publish: $target stopped answering on /ready" >&2; exit 1; }
echo "publish: $target is running"
