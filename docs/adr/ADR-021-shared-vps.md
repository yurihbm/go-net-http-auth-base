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

**Shared services** are a separate compose project, `docker/shared`, started once
per host:

- **PostgreSQL**, on `shared_internal` (`internal: true`) only, publishing no
  port.
- **Traefik**, the one publisher of 80 and 443, with a fixed address on
  `shared_edge` and one route file per app, watched for changes. It still has no
  Docker socket (ADR-013). Routes name the app's container, because every app
  answers to the alias `api`.

**One database and two roles per app**, created by `make db-provision`
(`docker/postgres/provision.sh`), which runs inside the server's container as its
superuser, so no app holds the server's superuser password:

- the schema owner is not a superuser and cannot create roles;
- `app_runtime` is shared by the whole server (ADR-019), so `CONNECT` is what
  isolates the apps: it is revoked from `PUBLIC` and granted to the app's login
  role only, never to `app_runtime`;
- the script refuses a role that already has access to another database, a
  database with another owner and a privileged role.

## Consequences

- The shared server is one point of failure and one place to upgrade. Backups
  stay per database, and the connection pools of all apps (`DB_MAX_CONNS`, 25 by
  default) must fit in its `max_connections` (100 by default).
- A database created by other means keeps `CONNECT` for `PUBLIC`, so app roles
  can connect to it, without grants on its tables. Provision every database on
  the server this way.
- Accepted residual risk: containers on a shared network reach each other's
  ports. A compromised app can call another API directly, bypassing Traefik, and
  its own `X-Forwarded-For` is not trusted there, since only the proxy's address
  is in `TRUSTED_PROXIES`. The database stays behind credentials and `CONNECT`.
- An app that runs alone must set `COMPOSE_PROFILES=db,proxy`; without it no
  database or proxy starts.
- A deployment made before the project had a name must be stopped once with
  `docker compose -p docker ... down` before the next `up`, since the container
  names are the same. The named volumes are kept.
