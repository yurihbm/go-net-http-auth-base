# ADR-013: Production Deployment on Dokploy

- **Status:** Accepted
- **Date:** 2027-01-01

## Context

Outside development the auth cookies are `Secure` (ADR-005; the OAuth, pending
sign-up and password reset flow cookies are also `__Host-` prefixed), so
production needs TLS. Projects created from this template run on one VPS,
maintained by one person, possibly beside other applications. ADR-012 needs a
known proxy address, and ADR-019 needs a database owner that is not the API's
role.

The template itself is never deployed, so what it ships has to be small and
must not become an infrastructure of its own to maintain.

## Decision

- **The template ships the API image**, built by `docker/Dockerfile`, plus a
  guide (`docs/DEPLOY.md`). There is no production compose file.
- **Dokploy runs it**, as an application from a registry image (GHCR). Its
  Traefik terminates TLS with Let's Encrypt, and the application's Swarm health
  check and update settings (`start-first`, rollback on failure) keep the
  previous version serving when a new one fails.
- **PostgreSQL is a Dokploy database resource**, one server per VPS.
  `docker/postgres/provision.sh` gives each app its own database, owner and API
  role, revokes `CONNECT` from `PUBLIC` and limits the connections of each role.
- **Migrations run outside the API container**, which never holds the owner's
  credential.
- **Only ports 80 and 443 are public**, enforced by the provider's firewall.
  The panel, SSH and the database are reached through Tailscale.
- **Backups** are Dokploy's, encrypted, to Cloudflare R2. Restores go through
  `make db-restore` (`pg_restore` and `docker/postgres/restore-grants.sql`), not
  Dokploy's button, because its dumps carry no owners or privileges.
- **Releases are one manual GitHub workflow** (`deploy/`, copied by derived
  projects): migrate from CI, publish through Dokploy's API, confirm through
  `X-Commit` on `/ready`, and record each release as a GitHub deployment, which
  a rollback reads. Only Dokploy's documented endpoints are used, and only
  their status code. The workflow takes no backup: the daily ones are the
  restore point, and a manual one precedes a risky change.
- **GitHub environments are optional.** Without one, only `main` releases, with
  the repository's secrets. With them, each has its own application, database,
  credentials and release history, and GitHub's deployment branch rule decides
  what it releases. A throwaway environment may reset its database on every
  deploy (`RESET_DB`, `deploy/reset.sql`, `postgres/seed.sql`), which
  production refuses.
- **Client IP.** `TRUSTED_PROXIES` is the subnet of `dokploy-network`, where
  Traefik reaches the API.

## Alternatives considered

- **Own compose stack with Traefik, PostgreSQL and telemetry** (the previous
  design). Full control and no panel, but proxy, TLS, updates, backups and
  their documentation are all the template's to maintain, and deploying still
  needs tooling of its own.
- **One PostgreSQL per app.** Stronger isolation, at the cost of the memory and
  backup configuration of each server on a single VPS.
- **Dokploy's auto deploy and rollbacks.** The first publishes before the
  migration runs and tells the pipeline nothing about the result; neither
  records the release or reverts the database.
- **A backup in CI before each migration.** A closer restore point, for a
  second copy of the storage credentials and `rclone` in every release. The
  guide describes how to add it.
- **`migrate down` to change branches in a throwaway environment.** It needs the
  files of what is applied, and fails after a force push or a half-applied
  migration.
- **Polling Dokploy's deployment status.** Its responses and statuses are not
  documented as a contract.
- **Managed PostgreSQL.** Less to operate, and a monthly cost per project.
- **A separate network for the database.** Applications on the server could not
  reach the database by network; Dokploy's setup and maintenance get more
  complex, and roles already deny other apps' databases.

## Consequences

- The guide, not versioned files, describes the server: it can drift from what
  is configured, and recreating a server is manual.
- Dokploy's panel controls Docker: whoever reaches it, or holds its API key,
  controls the server.
- Any container on `dokploy-network` can reach the API directly and forge
  `X-Forwarded-For`, and can try to connect to the database server.
- The database's port is published on every interface; only the provider's
  firewall keeps it private.
- A restore is a command run from the operator's computer, not a button; `postgres/restore_test.go` fails when
  `restore-grants.sql` no longer matches the migrations.
- GitHub holds the schema owner's password and the Dokploy key. As repository
  secrets, a workflow of any branch can read them; the Tailscale credential is
  restricted to `main`. Environments with a deployment branch rule narrow both.
- The key can create services and publish any image in its project.
- A migration or a revert that damages data is recovered up to the last backup.
- Environments share the server and `dokploy-network`: code of any branch
  deployed to one of them runs beside production.
- A single server and API instance: no high availability. The in-memory rate
  limiter stays correct for that reason (ADR-012).
