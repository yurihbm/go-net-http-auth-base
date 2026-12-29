# Go net/http Auth Base

[![Test](https://github.com/yurihbm/go-net-http-auth-base/actions/workflows/test.yml/badge.svg)](https://github.com/yurihbm/go-net-http-auth-base/actions/workflows/test.yml)
[![Lint](https://github.com/yurihbm/go-net-http-auth-base/actions/workflows/lint.yml/badge.svg)](https://github.com/yurihbm/go-net-http-auth-base/actions/workflows/lint.yml)

A clean, modular Go backend service template. Built with the standard `net/http`
library and focused on maintainability, testability, and following clean architecture
principles. This project comes with users CRUD, sign-up confirmed by an emailed one-time code, email/password and
OAuth (Google, GitHub, Microsoft) login with per-device refresh sessions, audit logs,
admin-only API reference and OpenTelemetry observability.

## 📂 Project Structure

The project follows a layered architecture pattern. For a detailed explanation of the logical architecture and design principles, please see [CONTRIBUTING.md](CONTRIBUTING.md#-architecture). The reasoning behind the key decisions (architecture, error handling, database, observability and security) is recorded in the [Architecture Decision Records](docs/adr/README.md).

### Directory Layout

```
go-net-http-auth-base/
├── cmd/
│   ├── api/            # Server: config, telemetry, DB pool, routes, middleware chain
│   └── promote-admin/  # One-shot CLI that promotes an existing user to admin
├── config/             # Environment variable loading and validation
├── internal/           # Private application code
│   ├── api/            # Request decoding/validation, responses, error mapping, cookies
│   ├── controllers/    # HTTP handlers (and API docs assets)
│   ├── services/       # Business logic
│   ├── repositories/   # Data access layer
│   ├── providers/      # External services (OAuth providers, email)
│   ├── domain/         # Core entities, DTOs, errors and interfaces
│   ├── factories/      # Composition root (dependency injection)
│   ├── middlewares/    # HTTP middlewares
│   ├── mocks/          # testify mocks of the domain interfaces
│   ├── commands/       # Logic behind the CLI in cmd/promote-admin
│   ├── infra/          # Background tasks: audit log partition manager, expired records sweeper
│   ├── tests/          # Cross-layer suites: e2e (HTTP) and integration (service + repositories)
│   ├── logger/         # slog setup
│   ├── telemetry/      # OpenTelemetry SDK bootstrap
│   ├── shared/         # Request context data
│   └── env/            # Typed environment variable lookups
├── postgres/           # Database layer
│   ├── migrations/     # Database migrations
│   ├── queries/        # SQL queries for sqlc
│   └── *.go            # Generated code, connection, query tracers, test helper
├── docker/             # Dockerfile, compose files and Grafana dashboards
└── docs/               # ADRs, OpenAPI spec, error and audit docs
```

## 🛠️ Tech Stack

- **Language**: Go 1.27
- **Database**: PostgreSQL 18
- **HTTP Router**: Standard library `net/http`
- **Database Driver**: `pgx/v5`
- **Authentication**: JWT (`golang-jwt/jwt`) in `HttpOnly` cookies, OAuth 2.0 with PKCE (`golang.org/x/oauth2`)
- **Validation**: `go-playground/validator`
- **Password Hashing**: `bcrypt` (`golang.org/x/crypto`)
- **Migrations**: `golang-migrate/migrate`
- **Query Generation**: `sqlc` (type-safe Go from SQL)
- **API Docs**: `swaggo/swag` v2 (OpenAPI 3.1) and a vendored [Scalar](https://github.com/scalar/scalar) API reference
- **Observability**: `log/slog`, OpenTelemetry (OTLP/HTTP), Grafana LGTM for development
- **Email**: Resend (logs the email in development)
- **Development**: `air` (live reload)
- **Testing**: `testify`, `testcontainers-go`

## 🚀 Getting Started

### Prerequisites

- Go 1.27 or higher
- Docker and Docker Compose
- Make
- Node.js 18+ (`npx tsx` runs the scaffolder scripts in `.claude/skills/`)
- `$(go env GOPATH)/bin` on your `PATH`, where `make setup` installs `air`, `migrate`, `sqlc` and `swag`

### Installation

1. **Clone the repository**

   ```bash
   git clone <repository-url>
   cd go-net-http-auth-base
   ```

2. **Rename the base module (optional)**

   See [Using this template](#-using-this-template).

3. **Install development tools**

   ```bash
   make setup
   ```

   This installs the pinned versions of `air`, `sqlc`, `migrate` and `swag`, and runs `go mod tidy`.

   Optionally run `make hooks` to enable the versioned pre-commit hook (see [CONTRIBUTING.md](CONTRIBUTING.md#-git-hooks)).

4. **Configure environment**

   ```bash
   cp .env.example .env
   ```

   Edit `.env` with your configuration. `JWT_SECRET` (at least 32 characters), `DATABASE_URL` and `API_ENV` (`development` or `production`) are required by the API, `MIGRATE_DATABASE_URL` by the migration targets, and the dev compose file also needs `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `APP_DB_USER`, `APP_DB_PASSWORD`, `PGADMIN_DEFAULT_EMAIL` and `PGADMIN_DEFAULT_PASSWORD` (`PROJECT_NAME` is optional and prefixes the container and volume names); see the Configuration section below for the rest.

5. **Start the database**

   ```bash
   docker compose --env-file .env -f docker/docker-compose.dev.yaml up -d
   ```

   A new data volume runs `docker/postgres/init/01-app-user.sh`, which creates the API's login role (`APP_DB_USER`, a member of `app_runtime`). For a volume created before that script existed, run `make db-app-user` once. The API connects as that role (`DATABASE_URL`) so row-level security applies, and refuses to start as a superuser, a `BYPASSRLS` role or the owner of the tables ([ADR-019](docs/adr/ADR-019-row-level-security.md)). Migrations run as the owner (`MIGRATE_DATABASE_URL`).

6. **Run migrations**

   ```bash
   make migrate-up
   ```

7. **Start the development server**

   ```bash
   air
   ```

   The server will start on `http://localhost:8080` (if API_PORT is not set) with live reload enabled.

### Creating the first admin

`/audit-logs` and `/docs/` require the admin role. Sign up normally (with email verification), then promote that account:

```bash
make promote-admin email=you@example.com
# production
docker compose --env-file .env -f docker/docker-compose.prod.yaml exec api ./promote-admin you@example.com
```

The command only promotes existing users, never creates them, and is idempotent: running it again for an admin is a no-op.

## 📝 Available Commands

### Development

```bash
air             # Run with live reload (development)
make setup      # Install all required tools for development
make build      # Build production binary (outputs to bin/app)
make tidy       # Tidy go.mod and go.sum
make hooks      # Enable the pre-commit hook (opt-in)
```

### Database

```bash
make migrate-up                             # Apply all pending migrations
make migrate-down                           # Rollback last migration
make migrate-create name=migration_name     # Create new migration files
make sqlc-gen                               # Generate Go code from SQL queries
```

### API Docs

```bash
make openapi-gen    # Regenerate docs/openapi/ from the handler annotations
```

The spec is generated by [swag](https://github.com/swaggo/swag) v2 (OpenAPI 3.1) from the doc comments on the handlers and committed under `docs/openapi/`; CI fails if it is out of date.

The Scalar API reference is served at `http://localhost:8080/docs/index.html` (spec at `/docs/openapi.json`) in every environment, but only for authenticated admins. Open `http://localhost:8080/docs/`: it is a public login gate that sends you straight to the reference if you already have an admin session (refreshing it when possible) and otherwise shows an email/password form that signs in through `POST /auth/login`. Non-admin users get an access-denied message. Authentication is cookie-based, so the `access_token` cookie it sets is sent by the browser on both the page and "Test Request" requests. The access token lasts 15 minutes; when it expires, reload `/docs/` to refresh the session or sign in again. The header has a Logout button, and sending `POST /auth/logout` from the reference also returns you to the login gate. Its assets are served by the API itself, with no requests to third parties.

### Testing

```bash
go test ./...                    # Run all tests (integration tests need Docker)
go test -short ./...             # Skip the integration tests
go test ./... -v                 # Run with verbose output
go test ./... -cover             # Run with coverage report
make test-e2e                    # Only the HTTP end-to-end suite (needs Docker)
make test-cover                  # Coverage (all suites count) without generated and wiring packages (writes coverage.out)
make show-cover                  # test-cover plus the per-function report CI posts on PRs
make check                       # Pre-PR checks: build, vet, lint, all tests, OpenAPI and sqlc drift
```

## 🌐 API Endpoints

Every response uses the [standard format](#api-response-format). Authenticated endpoints read the `access_token` cookie set by login.

The routes, request and response schemas and auth requirements are documented in the API reference at `/docs/`, which is the source of truth. `/docs/` serves a login page; the reference itself needs an admin session (sign in with an admin account, then it loads). The flows (sign-up, OAuth, sessions, step-up, email change) are explained in [docs/AUTH.md](docs/AUTH.md). `GET /health` and `GET /ready` are the liveness and readiness (database) probes.

OAuth callback contract for the frontend: the callback always ends in a `302` to the `redirect_uri` of the login step.
When the provider does not vouch for the email (GitHub unverified primary email, Microsoft), the user is not signed in:
the redirect carries `?verification=required` (existing query params are kept) and the `pending_signup` cookie, and a
code was emailed to the provider address. Show a code form and send `POST /auth/signup/verify` with
`credentials: "include"`; success signs the user in. `?error=verification_limited` means that address hit the email send
limit, so no code was sent and nothing is pending. Other failures use the provider's `?error=<code>` as before.

## ⚙️ Configuration

All variables are read and validated once at startup in `config/config.go`; the app refuses to start on a missing required value or a malformed one. `.env.example` is the starting point.

| Variable                                                                 | Default                        | Description                                                                                         |
| ------------------------------------------------------------------------ | ------------------------------ | --------------------------------------------------------------------------------------------------- |
| `API_ENV`                                                                | - (**required**)               | `development` (log email provider with the email body, non-`Secure` cookies) or `production` (JSON logs); any other value fails at startup |
| `API_PORT`                                                               | `8080`                         | HTTP port                                                                                           |
| `API_URL`                                                                | -                              | Public base URL, used to build the OAuth redirect URLs (`<API_URL>/auth/<provider>/callback`)       |
| `JWT_SECRET`                                                             | **required**                   | HS256 signing secret, at least 32 characters                                                        |
| `DATABASE_URL`                                                           | **required**                   | PostgreSQL connection string of the API, as a member of `app_runtime` (`APP_DB_USER`); never the owner or a superuser ([ADR-019](docs/adr/ADR-019-row-level-security.md)) |
| `MIGRATE_DATABASE_URL`                                                   | - (**required** by `make migrate-*`, `make sqlc-gen` and the prod `migrate` service) | PostgreSQL connection string of the schema owner, used only to run migrations; the API never reads it |
| `APP_DB_USER`, `APP_DB_PASSWORD`                                         | - (**required** by the compose `db` service) | Login role the init script creates for the API in `app_runtime`                            |
| `DB_MAX_CONNS`, `DB_MIN_CONNS`                                           | `25`, `5`                      | Pool size                                                                                           |
| `DB_MAX_CONN_LIFETIME`, `DB_MAX_CONN_IDLE_TIME`                          | `1h`, `30m`                    | Connection lifetimes                                                                                |
| `DB_HEALTH_CHECK_PERIOD`, `DB_CONNECT_TIMEOUT`                           | `1m`, `15s`                    | Pool health check and connect timeout                                                               |
| `DB_SLOW_QUERY_THRESHOLD`                                                | `200ms`                        | Queries slower than this are logged                                                                 |
| `DB_STATS_LOG_INTERVAL`                                                  | `30s`                          | Interval of the pool stats log                                                                      |
| `SESSION_MAX_AGE`                                                        | `720h` (30 days)               | Absolute lifetime of a login session (never extended by refreshes)                                  |
| `MAX_SESSIONS_PER_USER`                                                  | `10`                           | Sessions kept per user; the least recently used is evicted                                          |
| `ORGANIZATIONS_ENABLED`                                                  | `false`                        | Registers the organization management routes (`/organizations*`, `GET /users/me/organizations`); the personal organization and the `X-Organization-ID` middleware exist either way ([ORGANIZATIONS.md](docs/ORGANIZATIONS.md)) |
| `GOOGLE_CLIENT_ID`/`_SECRET`, `GITHUB_CLIENT_ID`/`_SECRET`, `MICROSOFT_CLIENT_ID`/`_SECRET` | -   | OAuth credentials                                                                                   |
| `OAUTH_CALLBACK_ALLOW_LIST`                                              | - (**required** in production) | Comma-separated `redirect_uri` values accepted after OAuth (exact match); https only in production                            |
| `CORS_ALLOWED_ORIGINS`, `CORS_ALLOWED_METHODS`                           | -                              | Comma-separated CORS allow lists (exact match); no `*` in production                                                      |
| `RATE_LIMIT_REQUESTS_PER_SECOND`, `RATE_LIMIT_BURST`                     | `20`, `50`                     | Per-IP token bucket                                                                                 |
| `RATE_LIMIT_CREDENTIALS_PER_MINUTE`, `RATE_LIMIT_CREDENTIALS_BURST`       | `5`, `10`                      | Stricter per-IP bucket on credential endpoints (login, sign-up, password reset, step-up; [ADR-015](docs/adr/ADR-015-http-edge-hardening.md)) |
| `TRUSTED_PROXIES`                                                        | -                              | Comma-separated CIDRs or IPs of reverse proxies whose `X-Forwarded-For` is trusted ([ADR-012](docs/adr/ADR-012-trusted-proxies.md)) |
| `RESEND_API_KEY`, `EMAIL_FROM`                                           | - (**required** outside development) | Resend credentials and sender; without a key, emails are only logged                          |
| `EMAIL_CHANGE_REVERT_URL`                                                | - (**required** outside development) | Frontend URL that receives the "it wasn't me" revert token                                     |
| `EMAIL_OAUTH_LINK_REVERT_URL`                                             | - (**required** outside development) | Frontend URL that receives the OAuth link undo token                                           |
| `ORGANIZATION_INVITATION_URL`                                             | - (**required** outside development with `ORGANIZATIONS_ENABLED`) | Frontend page of the invitations, linked from the invitation email (no token)   |
| `OTEL_*`                                                                 | see [Observability](#-observability) | OpenTelemetry export                                                                          |
| `TEST_DB_PORT_START`, `TEST_DB_PORT_END`                                 | `15432`, `15499`               | Host port range for the integration test database container (tests only)                            |

## 🐋 Docker

### Docker for Development

You may use the `docker/docker-compose.dev.yaml` file for development (it does not run the API itself; use `air`). It provides a local Postgres Database (localhost:5432), the pgAdmin application (localhost:5050) and the Grafana LGTM stack (Grafana at http://localhost:3000, default `admin`/`admin`; OTLP gRPC on 4317 and OTLP HTTP on 4318). Every port is bound to `127.0.0.1` only. You should provide a valid .env file and always pass it with `--env-file .env`: the compose files read it through `${VAR}` interpolation, so each container receives only the variables it needs (`POSTGRES_*` and `APP_DB_*` for the database, `MIGRATE_DATABASE_URL` for `migrate`, `PGADMIN_DEFAULT_EMAIL`/`PGADMIN_DEFAULT_PASSWORD` for pgAdmin); only the API gets the whole file.

```bash
docker compose --env-file .env -f docker/docker-compose.dev.yaml up -d --build  # Start services
docker compose --env-file .env -f docker/docker-compose.dev.yaml down                  # Stop services
docker compose --env-file .env -f docker/docker-compose.dev.yaml logs                  # View logs
```

To send traces and metrics to the LGTM stack, set these variables in your `.env`:

```bash
OTEL_ENABLED=true
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

### Docker for Production

To build and run the application in a production-ready Docker container, you have two options:

#### Option 1: Docker Compose with Traefik (Recommended)

This method sets up the application, a PostgreSQL database and [Traefik](https://traefik.io) as reverse proxy and TLS terminator with automatic Let's Encrypt certificates ([ADR-013](docs/adr/ADR-013-traefik-reverse-proxy.md)). TLS is required in production because the auth cookies are `Secure`/`__Host-`.

1. **Point DNS and open ports**: create an A/AAAA record for your domain pointing to the VPS and allow inbound ports 80 and 443 (80 redirects to 443 and serves as fallback for Let's Encrypt).

2. **Create the .env file**

   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

   Besides the usual variables, set `COMPOSE_PROFILES=db,proxy` (without it neither PostgreSQL nor Traefik starts), a `PROJECT_NAME` unique on the host, `API_ENV=production`, `API_DOMAIN` (the domain routed to the API, e.g. `api.example.com`), `ACME_EMAIL` (Let's Encrypt contact), `API_URL=https://<API_DOMAIN>`, `OAUTH_CALLBACK_ALLOW_LIST` and `CORS_ALLOWED_ORIGINS` with `https://` URLs, and, only if you change the `edge` subnet in the compose file, `TRUSTED_PROXIES` (the compose file defaults it to the current subnet, `172.30.0.0/24`). The API logs a warning at startup when `TRUSTED_PROXIES` is empty in production.

3. **Run with Docker Compose**

   ```bash
   docker compose --env-file .env -f docker/docker-compose.prod.yaml up -d --build
   ```

   The `docker/docker-compose.prod.yaml` file runs an ephemeral service called `migrate` that performs the database migration. When running the migration on a CI/CD pipeline, remove this service.

4. **Create the first admin** (after signing up through the API):

   ```bash
   docker compose --env-file .env -f docker/docker-compose.prod.yaml exec api ./promote-admin <email>
   ```

What the file runs is chosen in `.env` ([ADR-021](docs/adr/ADR-021-shared-vps.md)):

| Variable | Default | Description |
| --- | --- | --- |
| `COMPOSE_PROFILES` | - | `db` starts the app's PostgreSQL, `proxy` its Traefik |
| `INTERNAL_NETWORK`, `EDGE_NETWORK` | `<PROJECT_NAME>_internal`, `<PROJECT_NAME>_edge` | Name of the database and proxy networks |
| `INTERNAL_NETWORK_EXTERNAL`, `EDGE_NETWORK_EXTERNAL` | `false` | `true` joins an existing network instead of creating it |

A deployment made when the compose project was still named `docker` must be stopped once before the next `up` (the volumes are kept): `docker compose -p docker --env-file .env -f docker/docker-compose.prod.yaml --profile db --profile proxy down`.

Only Traefik publishes ports (80 and 443). The database sits on an `internal` network with no external access, and the API is reachable only through Traefik, which routes by the versioned file `docker/traefik/dynamic.yaml` (file provider; the Docker socket is not mounted, [ADR-013](docs/adr/ADR-013-traefik-reverse-proxy.md)). The domain and port come from `API_DOMAIN` and `API_PORT`. To add another service to the same Traefik, add a router and a service to that file. Always pass `--env-file .env` to `docker compose`, also for `down`, `logs` and `exec`.

#### Several apps on one VPS

Apps created from this template can share one PostgreSQL server and one Traefik ([ADR-021](docs/adr/ADR-021-shared-vps.md)). Nothing but Traefik publishes a port.

1. **Start the shared services once** (from a copy of `docker/shared/`), with a `.env` next to its compose file holding `POSTGRES_PASSWORD` (the server's superuser) and `ACME_EMAIL`:

   ```bash
   docker compose -f docker/shared/docker-compose.yaml up -d
   ```

2. **Configure each app's `.env`**, leaving `COMPOSE_PROFILES` empty:

   ```bash
   PROJECT_NAME=my-app   # unique on the host
   COMPOSE_PROFILES=
   INTERNAL_NETWORK=shared_internal
   INTERNAL_NETWORK_EXTERNAL=true
   EDGE_NETWORK=shared_edge
   EDGE_NETWORK_EXTERNAL=true
   TRUSTED_PROXIES=172.30.0.2
   # Database and roles of this app only; use URL-safe passwords
   POSTGRES_DB=my_app
   POSTGRES_USER=my_app_owner
   POSTGRES_PASSWORD=change-me-owner
   APP_DB_USER=my_app_api
   APP_DB_PASSWORD=change-me-api
   MIGRATE_DATABASE_URL=postgres://my_app_owner:change-me-owner@postgres:5432/my_app?sslmode=disable
   DATABASE_URL=postgres://my_app_api:change-me-api@postgres:5432/my_app?sslmode=disable
   ```

3. **Create the app's database and roles** (idempotent; it needs no superuser password, and it keeps the password of a role that exists):

   ```bash
   make db-provision
   ```

4. **Start the app** with the same command as above, then **route to it**: copy `docker/shared/routes/app.yaml.sample` to `<app>.yaml` beside it and set the domain and `http://<PROJECT_NAME>-api-prod:<API_PORT>`. Traefik reloads by itself.

The two choices are independent: an app can keep its own database (`COMPOSE_PROFILES=db`, default internal network) behind the shared Traefik. An app running alone uses the subnet of `shared_edge`, so stop it before starting the shared services. Size the connection pools so `DB_MAX_CONNS` summed over the apps stays below the server's `max_connections` (100 by default), and back up each database (`pg_dump`).

#### Option 2: Manual Build & Run (no TLS)

1. **Build the image**

   ```bash
   docker build -f docker/Dockerfile -t go-net-http-auth-base .
   ```

2. **Run the container**

   You can pass environment variables using the `--env-file` flag:

   ```bash
   docker run -d \
     -p 8080:8080 \
     --env-file .env \
     --name app \
     go-net-http-auth-base
   ```

   Or pass them individually:

   ```bash
   docker run -d \
     -p 8080:8080 \
     -e DATABASE_URL="postgresql://user:pass@host:5432/db" \
     --name app \
     go-net-http-auth-base
   ```

   Note: When running manually, ensure the `DATABASE_URL` points to a reachable PostgreSQL instance that has the latest migration applied.

## 🗄️ Database

The project uses PostgreSQL with the following tools:

- **Migrations**: Managed with `golang-migrate` in `postgres/migrations/`
- **Query Generation**: SQL queries in `postgres/queries/` are converted to type-safe Go code using `sqlc`
- **Connection Pooling**: Handled by `pgx/v5`

### Schema Changes

While this repository is still a template, schema changes go into `postgres/migrations/000001_init_db.up.sql`/`.down.sql` instead of new migration files (see [ADR-003](docs/adr/ADR-003-database-strategy.md)). Once you bootstrap a real service from it, create new migrations:

```bash
make migrate-create name=add_products_table
```

This creates two files in `postgres/migrations/`:

- `XXXXXX_add_products_table.up.sql` - Forward migration
- `XXXXXX_add_products_table.down.sql` - Rollback migration

### Adding Database Queries

1. Write your SQL in `postgres/queries/*.sql`
2. Run `make sqlc-gen` to generate type-safe Go code
3. Use the generated methods in your repositories

## 🧪 Testing

The project includes tests for all layers:

- **Controller Tests**: Test HTTP handlers and routing with mocked services
- **Service Tests**: Test business logic with mocked dependencies
- **Repository Tests**: Integration tests against a real PostgreSQL

Tests use `testify` for assertions and mocking (mocks live in `internal/mocks/`). Integration tests (`internal/repositories`, `internal/infra`) start a disposable `postgres:18-alpine` container with [testcontainers](https://golang.testcontainers.org/) through `postgres.NewTestPool` and apply the migrations, so they only need a running Docker daemon. `go test -short ./...` skips them.

## 📦 Project Structure Details

### Dependency Injection

The `factories` package is the composition root. `NewDependencies` builds the shared repositories, services and middlewares once, and thin per-controller factories wire them into controllers:

```go
deps, err := factories.NewDependencies(pool, cfg)
// ...
factories.UsersFactory(deps).RegisterRoutes(mux)
factories.AuthFactory(deps, cfg).RegisterRoutes(mux)
```

### API Response Format

All API responses follow a standardized format defined in `internal/api/response.go`:

```jsonc
{
  "data": { ... },      // Success response data (null on errors)
  "message": "...",     // Message key (e.g. "users.create.success")
  "error": "...",       // Error message key (if any)
  "details": { ... },   // Per-field validation errors (if any)
  "meta": { ... }       // Pagination: total, limit, next_cursor
}
```

Messages and errors are dot-separated keys meant for client-side translation. Error types and their HTTP status codes are described in [docs/ERRORS.md](docs/ERRORS.md).

## 📈 Observability

Traces, metrics and logs are exported with OpenTelemetry (OTLP/HTTP) and are disabled by default.

1. Start the Grafana LGTM stack with the dev compose (`docker compose --env-file .env -f docker/docker-compose.dev.yaml up -d lgtm`).
2. Set `OTEL_ENABLED=true` in `.env` (the default endpoint `http://localhost:4318` points at LGTM) and start the API.
3. Open Grafana at http://localhost:3000 (`admin`/`admin`).

Five dashboards are provisioned from `docker/grafana/dashboards/`: **API RED** (rate, errors, duration), **Go runtime**, **Database** (query latency and connection pool), **Logs** and **Request investigation**. **Logs** shows (volume by level, HTTP requests by status, a request table with the error message, an application logs table with the function, file and line that logged, and filterable log panels that append method, path, status, error and call site to each line; the `trace_id` of a row links to Tempo). Each dashboard starts with a row of stat tiles and has a dropdown to jump to the others. **Request investigation** is the per-request view: it starts from the `X-Request-UUID` response header (or a trace ID) and shows the trace waterfall, its database queries and its logs; the `trace_id` links of the Logs dashboard open it. Use the `service` variable to pick the service. The sample dashboards bundled with the `lgtm` image are disabled by overriding its `grafana-dashboards.yaml` provider with `docker/grafana/provisioning/empty.yaml`.

Logs carry `trace_id`/`span_id`, so a trace in Tempo links to its logs in Loki (and a log line links back to its trace).

| Variable                      | Default                     | Description                                   |
| ----------------------------- | --------------------------- | --------------------------------------------- |
| `OTEL_ENABLED`                | `false`                     | Turns on traces, metrics and log export       |
| `OTEL_SERVICE_NAME`           | `go-net-http-auth-base`     | `service.name` reported to the backend        |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318`     | OTLP/HTTP endpoint                            |
| `OTEL_TRACES_SAMPLER_ARG`     | `1.0`                       | Trace sampling ratio, between 0 and 1         |

## 🔐 Security

- Passwords are hashed using bcrypt
- Accounts only exist once the email is proven: sign-up emails a 6-digit code that only works in the browser that started it (HttpOnly `pending_signup` cookie), with per-address send and failure limits ([ADR-008](docs/adr/ADR-008-otp-email-proof-and-verified-accounts.md))
- Short-lived JWTs (15 min access, 7 day refresh) sent only as `HttpOnly`, `SameSite=Strict` cookies (`Secure` outside development); the app refuses to boot with a `JWT_SECRET` shorter than 32 characters
- Server-side, per-device sessions with refresh token rotation and reuse detection; logout ends the current session
- OAuth with PKCE, a state nonce bound to the browser, an exact `redirect_uri` allow list, and account creation/linking only through emails proven by the provider or by a one-time code
- Self-or-admin authorization on user endpoints, admin-only audit logs and API reference
- Exact-match CORS and per-IP rate limiting; `X-Forwarded-For` is only trusted from the proxies listed in `TRUSTED_PROXIES` ([ADR-012](docs/adr/ADR-012-trusted-proxies.md))
- Audit log of security-relevant actions ([docs/AUDIT.md](docs/AUDIT.md))
- Prepared statements via sqlc to prevent SQL injection

The threat model and the accepted residual risks (for example, access tokens stay valid for up to 15 minutes after logout) are in [ADR-005](docs/adr/ADR-005-security-approach.md).

## 🧩 Using this template

Checklist after creating a repository from this template:

1. **Rename the project.**

   ```bash
   make rename module=github.com/acme/foo name=foo title="Foo API"
   ```

   `module` is the Go module path, `name` a lowercase slug and `title` the human-readable name. The command rewrites the repository text files (it skips `.git/`, `.env*` except `.env.example`, `go.sum`, binaries and `docs/openapi/`, which is regenerated at the end with `make openapi-gen`, so `swag` must be installed):

   | Occurrence | Becomes |
   | --- | --- |
   | `module` line in `go.mod` and Go import paths (including the scaffolder templates) | `module` |
   | `go-net-http-auth-base` as a name: default `OTEL_SERVICE_NAME`, `User-Agent`, Grafana dashboards and provisioning, the dev compose mount, Docker examples | `name` |
   | `${PROJECT_NAME:-auth-base}` in the compose files | `${PROJECT_NAME:-<name>}` |
   | `Go net/http Auth Base` (README and CONTRIBUTING headings) and the OpenAPI `@title` (`... API`) | `title` |
   | `auth-base` and `authbase@` in `.env.example` (database name, pgAdmin password and email) | `name` and `<name without hyphens>@` |
   | `yurihbm/go-net-http-auth-base` (badges, clone URL) | `<owner>/<repo>` when `module` starts with `github.com/<owner>/<repo>`; otherwise left in place and listed as a manual step |

   The command fails when `module` is already the current one, so a repeated run with the same arguments changes nothing. Only the module path is read from `go.mod`; the other strings are matched literally, so after a rename a later one only updates the module path and Go imports.
2. Fix what the tool does not rewrite, which is anything that is not the literal strings above:
   - Your local `.env`, which the tool never touches: set `PROJECT_NAME` (optional, it defaults to `name`) and the database name to match `.env.example`.
   - `README.md`: the one-line description under the title, the "Rename the base module" quickstart step (and renumber the steps after it) and the `OTEL_SERVICE_NAME` default if the table is now misaligned.
   - Template wording in the ADRs and in `docs/adr/README.md` (see [Leaving the template phase](#leaving-the-template-phase)).
3. Review the diff and commit it.
4. Remove the rename tool, which is only needed once: delete `tools/rename/`, the `rename` target (and its `.PHONY` entry) in the `Makefile`, the `tools/` exclusion in `.golangci.yml`, the "Rename the base module" quickstart step and step 1 of this checklist.
5. Update the copyright holder in `LICENSE`.
6. Add a `CODEOWNERS` file in `.github/`.
7. Fill in `SECURITY.md`: remove the template notice and the placeholders (contact, support policy, response times).
8. GitHub disables scheduled workflows after 60 days without repository activity; re-enable them in the Actions tab.
9. Finish with `make check`, then delete this whole section once every step is done. In the commit, state that the template phase is over.

### Leaving the template phase

While this is a template, ADRs are edited in place to describe its final state, and schema changes go into `postgres/migrations/000001_init_db.*`. Leave the phase when you bootstrap the real service, ideally in the same PR as the rename, switching both rules. `000001_init_db` becomes the baseline, and from then on applied migrations are never edited and accepted ADRs are never rewritten.

**ADR-003 and the other ADRs.** Before the first deployment nothing depends on the history of the decisions, so edit the ADRs in place one last time, so the set describes the initial state of the project, instead of writing a superseding ADR for [ADR-003](docs/adr/ADR-003-database-strategy.md):

- `docs/adr/ADR-003-database-strategy.md`: state the versioned-migration policy directly in **Decision** (baseline never edited, every change a new pair from `make migrate-create` with a working `.down.sql`), and replace the "folding changes into the initial migration only works while there is no production data" bullet in **Consequences**.
- Replace the template wording in the **Context** of ADR-001, ADR-003, ADR-004, ADR-005, ADR-006 (also its k6 bullet), ADR-010 and ADR-014 with the project's own.
- `docs/adr/README.md`: drop the intro's "behind this template" and the template-phase point of "Writing a new ADR", keeping the immutability point.

If the phase is left after the first real deployment instead, do not rewrite ADR-003: write a new ADR that supersedes it and set the old status to `Superseded by ADR-00N`.

**Schema workflow.** Replace every "Template Phase" statement with the migration workflow (`make migrate-create`, never edit an applied migration):

- `AGENTS.md` (`CLAUDE.md` is a symlink to it): the `go-migration-scaffolder` bullet under **Skills**, the `make migrate-create` line under **Commands** ("not during the template phase"), the **Template Phase** rule under **Workflow** and the template-phase sentence of the **Immutability** bullet.
- `CONTRIBUTING.md`: the **Schema** bullet and the template-phase clause in the ADR section.
- `README.md`: the **Schema Changes** paragraph.
- `.claude/rules/repositories.md`: the **Schema** bullet.
- `.claude/skills/go-migration-scaffolder/SKILL.md`: the description, and the "Choose the Workflow" and "Template Workflow" sections, keeping the migration workflow.
- `.claude/skills/go-resource-scaffolder/SKILL.md` (step 3 of the next steps) and `scripts/scaffold.ts` (the schema step it prints): point to `make migrate-create` instead of `000001_init_db`.

### Recommended GitHub settings

- Branch protection on `main`: require a pull request, require signed commits and require these status checks, named after the jobs in `.github/workflows`: `lint`, `test`, `sqlc-drift`, `govulncheck` and `docker-build`.
- `docker-build` builds the image only when `docker/**`, `go.mod`, `go.sum`, `.dockerignore` or `docker.yml` change. Otherwise the job is skipped, which satisfies the required check. Keep that filter in the `changes` job rather than in `on.paths`: a workflow skipped by a trigger filter never reports its checks, and a required check that never reports blocks the merge.
- Allow merge commits only. Rebase and squash merges are re-created by GitHub and produce unsigned commits on `main`.
- Enable Dependabot alerts and security updates, and private vulnerability reporting (see [SECURITY.md](SECURITY.md)).
- Enable secret scanning with push protection, and CodeQL default setup for Go and GitHub Actions.
- Set the default `GITHUB_TOKEN` permissions to read-only and do not let Actions approve pull requests.
- In the `main` ruleset, block deletion and force pushes (non-fast-forward).

These are optional recommendations that mirror this template repository's own setup. Each derived project chooses its own settings. Secret scanning, push protection and code scanning are paid features for private repositories (GitHub Secret Protection and GitHub Code Security).

## 🤝 Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) for the conventions and the process for submitting pull requests. AI agents follow [AGENTS.md](AGENTS.md) (`CLAUDE.md` is a symlink to it).
