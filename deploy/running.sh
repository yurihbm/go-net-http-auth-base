#!/bin/sh
# Prints the commit the application answers with, or nothing when it does not
# answer. No --fail: an application answering 503 still has to accept a fix.
set -eu

curl -s --max-time 5 -D - -o /dev/null "$API_URL/ready" |
	tr -d '\r' | awk 'tolower($1) == "x-commit:" { print $2 }'
