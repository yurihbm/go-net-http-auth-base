# ADR-021: Several Apps on One Host

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

A VPS often runs more than one project. An app that starts its own PostgreSQL
and reverse proxy wastes memory on a second database server and cannot start a
second proxy on ports 80 and 443. Compose also names a project after the
directory of its file, so every app created from this template would be the
project `docker`, and deploying one would treat the containers of another as its
own.

The alternatives considered were:

- **each app's production file starting its own PostgreSQL and Traefik**, turned
  off by profiles on a shared host: two topologies to keep in step, and two
  definitions of the same services;
- **a second compose file or override per topology**: every `up`, `down` and
  `logs` needs the right list of `-f` flags, and forgetting one changes what is
  deployed.

## Decision

A host has **shared services**, a compose project of their own (`docker/shared`)
started once, also when it runs a single app:

- **PostgreSQL**, on `shared_internal` (`internal: true`) only, publishing no
  port.
- **Traefik**, the one publisher of 80 and 443, with a fixed address on
  `shared_edge` and one route file per app, watched for changes. It still has no
  Docker socket (ADR-013). Routes name the app's container, because every app
  answers to the alias `api`.
- **Grafana LGTM**, optional (`observability` profile), receiving OTLP from every
  app on `shared_edge`. Each app sets its own `OTEL_SERVICE_NAME`, which the
  dashboards already filter by. Grafana requires a password, refuses anonymous
  visitors and is published on the loopback; OTLP is not published. Loki, Tempo,
  Prometheus and Pyroscope have no authentication, so they listen only inside
  the container, and Loki's deletion API is off. Tempo takes its listen address
  from its config file, a copy of the image's in `docker/shared/`.

`docker/docker-compose.prod.yaml` runs one app (`migrate` and `api`) and joins
those networks. Its project name is `<PROJECT_NAME>-prod`, unique per app on the
host.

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
- Accepted residual risk: `grafana/otel-lgtm` is published for development, demo
  and test environments. One container holds every app's telemetry, without
  redundancy, and any container on `shared_edge` can write to it, so it can be
  forged. The endpoint is a variable, so moving to a dedicated backend changes
  no code.
- Accepted residual risk: containers on a shared network reach each other's
  ports. A compromised app can call another API directly, bypassing Traefik, and
  its own `X-Forwarded-For` is not trusted there, since only the proxy's address
  is in `TRUSTED_PROXIES`. The database stays behind credentials and `CONNECT`.
