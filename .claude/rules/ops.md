---
paths:
  - "docker/**"
  - "deploy/**"
  - ".github/**"
  - ".dockerignore"
  - "Makefile"
---

# CI, Docker and Deployment

## GitHub Actions

- Reference official GitHub actions (`actions/*`) and the verified publishers already in use (`docker/*`, `golangci/*`) by major tag (`actions/checkout@v7`). Pin every other third-party action by full commit SHA with a `# vX.Y.Z` comment, as `marocchino/sticky-pull-request-comment` is in `test.yml`. Dependabot updates the tags, the SHAs and the comments.
- Give every workflow a `concurrency:` block (`${{ github.workflow }}-${{ github.ref }}`, cancel in progress only for pull requests) and least-privilege `permissions:`, at the workflow level or per job (`test.yml` grants `pull-requests: write` only to the `test` job).
- Read tool versions from the `Makefile` (`SWAG_VERSION`, `SQLC_VERSION`, `GOLANG_MIGRATE_VERSION`, parsed with `sed`) and the Go version from `go.mod` (`go-version-file: go.mod`), so local and CI tools match. Keep the `NAME = vX.Y.Z` format of those Makefile lines.
- Job names are the required status checks listed in the "Branch protection" item of `README.md` (`lint`, `test`, `sqlc-drift`, `govulncheck`, `docker-build`). Rename or add a job there in the same change. Filter a required job by changed paths at the job level (a `git diff` job feeding `if:`, as `docker.yml` does), never with `on.paths`: a workflow skipped by its trigger never reports, and the required check blocks the merge.
- `make check` mirrors the required checks locally; keep it in sync when a job gains a step.

## Dependabot

`.github/dependabot.yml` covers `gomod`, `github-actions`, `docker` and `docker-compose` (directory `/docker`), weekly. A new ecosystem or a file outside those directories needs an entry.

## Docker Images and Compose

- Pin every image to an exact version tag (`postgres:18-alpine`, `grafana/otel-lgtm:0.38.1`), so builds are reproducible and Dependabot can bump them. The `golang` builder tag in `docker/Dockerfile` matches the `go` line of `go.mod`.
- `docker/Dockerfile` builds both binaries, `api` and `promote-admin`, with `CGO_ENABLED=0`, `-trimpath` and `-ldflags="-s -w"` (`api` also gets the `COMMIT` build argument, reported by `/ready`), and runs them as the non-root user `1000`. A new `cmd/` binary gets the same build line and `COPY`.
- `.dockerignore` keeps `docs/openapi/` and `internal/controllers/assets/` in the build context: `DocsController` imports the embedded spec and embeds the assets. Exclude new paths only when no Go package needs them.
- Least-privilege env: every service lists the `${VAR}`s it uses under `environment:` (details in `.claude/rules/config.md`).
- The dev compose mounts `docker/postgres/init` into the `db` service's `/docker-entrypoint-initdb.d`; `01-app-user.sh` creates the API's login role in `app_runtime` when a volume is initialized (`make db-app-user` runs it on an existing dev volume, ADR-019).
- Dev compose (`docker-compose.dev.yaml`) binds every published port to `127.0.0.1`.

## Production

Production is the API image on Dokploy, with PostgreSQL as a Dokploy database ([ADR-013](../../docs/adr/ADR-013-production-deployment.md), `docs/DEPLOY.md`); there is no production compose. `docker/postgres/provision.sh` creates each app's database and roles (`make db-provision`, covered by `postgres/provision_test.go`): keep `CONNECT` revoked from `PUBLIC` and never grant it to `app_runtime`. `docker/postgres/restore-grants.sql` repeats the migrations' privileges after a restore (`postgres/restore_test.go` fails when they diverge). `make db-restore` (`db-restore.sh` on the operator's machine, `restore.sh` in the server's image; `postgres/db_restore_test.go`) restores a backup in one transaction; its `rclone` image tag is not covered by Dependabot.

`deploy/` holds the release of derived projects: `run.sh` (used by the sample workflow `deploy/workflows/release.yml`, which stays outside `.github/` so it never runs here), `release.sh` (what a deploy or rollback does, no side effects), `publish.sh`, `running.sh` and `reset.sql` (with `postgres/seed.sql`, for environments that reset their database; `postgres/seed_test.go`). Change a script with its test first (`go test ./deploy/`; `testdata/gh` stands in for the GitHub CLI). The scripts rely only on documented Dokploy endpoints and their status code.
