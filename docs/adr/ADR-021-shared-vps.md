# ADR-021: Several Apps on One Host

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

A VPS often runs more than one project. A production compose file that always
starts its own PostgreSQL and reverse proxy wastes memory on a second database
server and cannot start a second proxy on ports 80 and 443. Compose also names a
project after the directory of its file, so every app created from this template
would be the project `docker`, and deploying one would treat the containers of
another as its own.

The alternatives considered were:

- **a second compose file or override per topology**: every `up`, `down` and
  `logs` needs the right list of `-f` flags, and forgetting one changes what is
  deployed;
- **detecting an external database and starting a local one otherwise**: an
  outage of the shared server would bring the API up on an empty database;
- **one compose file configured by variables**, each app declaring what it
  runs.

## Decision

`docker/docker-compose.prod.yaml` stays the only production file of an app, and
`.env` says what it runs:

- **Project name** `<PROJECT_NAME>-prod`, unique per app on the host.
- **Profiles** (`COMPOSE_PROFILES`): `db` starts the app's PostgreSQL and `proxy`
  its Traefik. An app that has neither uses the ones already on the host.
  `migrate` and `api` depend on `db` only when it is part of the deployment.
- **Networks**: `edge` and `internal` are created by the app unless
  `EDGE_NETWORK`/`INTERNAL_NETWORK` name an existing network and
  `EDGE_NETWORK_EXTERNAL`/`INTERNAL_NETWORK_EXTERNAL` are `true`.

Nothing is detected: the same `.env` always produces the same deployment, and an
unreachable database fails the `migrate` service instead of being replaced.

## Consequences

- An app that runs alone must set `COMPOSE_PROFILES=db,proxy`; without it no
  database or proxy starts.
- A deployment made before the project had a name must be stopped once with
  `docker compose -p docker ... down` before the next `up`, since the container
  names are the same. The named volumes are kept.
