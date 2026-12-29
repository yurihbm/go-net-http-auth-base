# ADR-013: Traefik Reverse Proxy and TLS in Production

- **Status:** Accepted
- **Date:** 2026-11-24

## Context

Outside development the auth cookies are `Secure` (ADR-005; the OAuth, pending
sign-up and password reset flow cookies are also `__Host-` prefixed), so
browsers drop them over plain HTTP and logins do not stick: production needs
TLS. A VPS has a known and small set of routes, and everything on it sits behind
one Traefik, shared by its apps (ADR-021).
ADR-012 needs a known proxy address to trust `X-Forwarded-For`.

Traefik is the only container that faces the internet, so it must not hold
more privileges than routing needs.

## Decision

- **Traefik v3, pinned to an exact tag.** It terminates TLS with Let's Encrypt
  (TLS-ALPN challenge, certificates in the `traefik_acme` volume) and redirects
  port 80 to 443. Its static configuration is `command:` flags only.
- **File provider, no Docker socket.** Traefik is one of the services the host
  shares (`docker/shared/`, ADR-021). Routes are one file per app in
  `docker/shared/routes/`, mounted read-only and watched, so adding an app does
  not restart it. Each file holds the router (`Host`, entry point `websecure`,
  `letsencrypt` certificate resolver) and the service
  (`http://<PROJECT_NAME>-api-prod:<API_PORT>`).
- **Networks.** `shared_edge` (fixed subnet `172.30.0.0/24`) holds Traefik and
  the APIs; `shared_internal` (`internal: true`) holds the database, the
  migrations and the APIs. The database has no route to the outside. Each API
  sits on both, so it keeps outbound access (OAuth providers, email, telemetry)
  through `shared_edge`.
- **Client IP.** Traefik has the fixed address `172.30.0.2`, outside the range
  Docker assigns from, and `docker-compose.prod.yaml` sets `TRUSTED_PROXIES`
  for the API to `${TRUSTED_PROXIES:-172.30.0.2}`, so the API trusts
  `X-Forwarded-For` only from Traefik. Traefik's default forwarded-headers
  behavior stays on, so `X-Forwarded-*` sent by clients is discarded and
  replaced.
- Only Traefik publishes ports. The dashboard and API are disabled.

## Alternatives considered

- **Docker provider with label-based routing.** Services declare their routers
  through Docker labels and are discovered automatically, but Traefik needs
  `/var/run/docker.sock`. Access to the socket is root-equivalent control of the
  host: a read-only mount (`:ro`) only protects the socket file, not the Docker
  API behind it, so a compromised Traefik could start privileged containers. A
  socket proxy would reduce that at the cost of one more service. With a small
  set of routes per VPS, discovery adds nothing.
- **Caddy, or nginx plus certbot.** They were weighed when label-based
  discovery was the goal: Caddy has simpler ACME but static per-host
  configuration, and nginx needs certbot for renewal (more moving parts) and has
  no discovery. With the file provider, routing is static here as well, so Caddy
  would be roughly equivalent. Traefik stays because it is already integrated
  (ACME, the HTTP to HTTPS redirect and the file-provider routes are in place);
  nginx would still add a separate certificate renewal.

## Consequences

- Traefik has no path to the Docker API. Remaining mitigations: no dashboard or
  API, a pinned image, only ports 80/443 exposed.
- A new app on the host adds its own route file, with router and service names
  unique across the files, and joins `shared_edge`.
- A single Traefik and API instance on one host: no high availability. The
  in-memory rate limiter stays correct for that reason (ADR-012).
- `TRUSTED_PROXIES` must be Traefik's address. Changing it in the shared compose
  file requires changing the default (or setting the variable), or clients share
  the proxy's rate limit bucket again.
- `ACME_EMAIL` is a required variable of the shared services, and each domain
  must resolve to the VPS before its route is added, for the certificate to be
  issued.
