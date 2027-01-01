# ADR-019: Row-Level Security and the API Database Role

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

Organizations (ADR-018) isolate data between groups of users. The services
check memberships, but every repository query of a project created from this
template must also filter by organization. One forgotten `WHERE
organization_uuid = $1`, or a lookup by UUID that does not check the
organization, returns another organization's rows.

PostgreSQL row-level security (RLS) adds a filter to every query on a table,
applied by the database. It does not apply to superusers, to roles with
`BYPASSRLS` or to the owner of the table, and the API used to connect as the
owner of every table.

The alternatives considered were:

- **isolation in the application only**: every query filters by organization,
  enforced by review and tests; simple, but a single mistake leaks data;
- **RLS that also enforces the organization roles** (`viewer` cannot write):
  duplicates in SQL the rules the services already apply, with poorer errors;
- **RLS for isolation between organizations only**, with the roles checked in
  the services.

## Decision

- **Two database roles.** Migrations run as the schema owner
  (`MIGRATE_DATABASE_URL`, used by the `Makefile`; in production, by whoever
  runs the migrations, never the API container). The API connects (`DATABASE_URL`) as a login role that is a member
  of `app_runtime` (`NOLOGIN NOBYPASSRLS`, created by the migration with
  `SELECT`/`INSERT`/`UPDATE`/`DELETE` on the tables and default privileges for
  new ones). The login role is created by `docker/postgres/init/01-app-user.sh`
  in development and by `docker/postgres/provision.sh` in production
  (`APP_DB_USER`, `APP_DB_PASSWORD`). The latter also creates the app's own
  database and owner, and lets only its roles connect to it (ADR-013). `cmd/api` refuses to start when its role
  is a superuser, has `BYPASSRLS` or owns tables (`postgres.EnsureRuntimeRole`).
- **Identity per transaction.** The request's user travels in the context
  (`domain.ContextWithActor`, set by `AuthMiddleware`). Repositories of tables
  with RLS are built on `repositories.ScopedDB`, which runs
  `set_config('app.user_uuid', <uuid>, true)` before their statements: inside a
  `WithinTx` once per actor, and outside one in a short transaction of its own.
  The setting is local to the transaction, so it never leaks to the next user
  of a pooled connection. Without an actor it is empty and the policies hide
  every row: the default fails closed.
- **Admins are read from the database.** Only the user UUID is sent;
  `app_is_admin()` reads `users.role`, so a demotion applies at once, not when
  the access token expires.
- **Policies isolate organizations.** `organizations` and
  `organization_members` have RLS enabled (not forced), with one policy each:
  visible and writable to members of the organization and to admins. Roles
  inside the organization (`owner`, `editor`, `viewer`) stay in the services.
  Every new table with an `organization_uuid` gets the same policy.
  `organization_invitations` adds one reader: the invitee (the row's email
  equals `app_user_email()`) can read and delete it, but only members and
  admins write it.
- **`SECURITY DEFINER` functions** run as the schema owner, which bypasses the
  policies (they are not forced), with a fixed `search_path` and `EXECUTE`
  granted only to `app_runtime`:
  - `app_is_organization_member` and `app_is_admin`, used by the policies (a
    policy on `organization_members` that queried it directly would recurse);
  - `app_create_organization`, which inserts an organization and its first
    owner in one statement (separately, the policies would reject both rows)
    and only lets the current user be that owner;
  - `app_ensure_audit_logs_partition`, because the API role cannot create
    tables.
  - `app_user_email`, the current user's email for the invitation policy;
  - `app_accept_organization_invitation`, which consumes a pending invitation
    sent to the current user's email and adds the membership (the invitee is
    not a member yet, so the policies would reject it);
  - `app_list_my_organization_invitations`, which returns the current user's
    invitations with the organization name the invitee cannot read yet;
  - `app_delete_expired_organization_invitations`, for the sweeper, which runs
    without a current user.
- Foreign key actions (cascades) are not subject to RLS, so deleting a user
  still removes their memberships and personal organization.

## Consequences

- A query that forgets the organization filter returns nothing outside the
  caller's organizations instead of another organization's data.
- RLS protects against bugs in the application, not against a compromised API:
  the API role can set `app.user_uuid` to any value.
- A rejected row looks like a missing row (`404`) or an `insufficient_privilege`
  error, never a `403` with a precise key; the services keep returning those.
- Statements on tables with RLS outside a transaction cost an extra
  `BEGIN`/`set_config`/`COMMIT`, and every policy check runs a membership
  lookup (indexed by `(user_uuid, organization_uuid)`).
- Deployments need a second database role and a second URL. A data volume
  created before this decision needs `make db-app-user`. `app_runtime` is
  cluster-wide, so the down migration only removes its privileges in the
  database.
- A dump without owners and privileges loses the grants above:
  `docker/postgres/restore-grants.sql` puts them back after a restore.
- Integration tests connect as an `app_runtime` member too (`NewTestPool`
  returns the app and owner pools), so RLS is exercised by every test.
