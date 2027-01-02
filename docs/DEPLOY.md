# Deploy

Production runs the API image on [Dokploy](https://docs.dokploy.com) in a VPS, with PostgreSQL as a Dokploy database ([ADR-013](adr/ADR-013-production-deployment.md)). The template is never deployed itself: follow this guide in a project created from it, after [leaving the template phase](../README.md#leaving-the-template-phase), so that applied migrations are never edited.

You need a VPS (Ubuntu LTS, `amd64`), a domain, a [Tailscale](https://tailscale.com) account, a [Cloudflare R2](https://developers.cloudflare.com/r2/) bucket and a password manager. Keep every password and key generated below in the password manager, not on the server only.

There are two ways to publish a version: with the GitHub workflows of [section 6](#6-deploy-and-rollback-from-github) (recommended), or by hand. Sections 1 to 5 set up the server for both; a step marked **by hand** is skipped with the workflows, which build, migrate and deploy by themselves, the first time included.

## 1. Server

Do these in order, so you never lock yourself out.

1. Install Tailscale on the server and on your computer, and check that SSH works over the Tailscale address. The Personal plan is for non-commercial use; without Tailscale, reach the panel and the database through an SSH tunnel and keep port 22 open to key authentication only.
2. In the **provider's** firewall, allow inbound 80/tcp, 443/tcp and 443/udp only. Do not rely on `ufw`: ports published by Docker bypass it.
3. Install Dokploy on a fresh server (the installer leaves any existing Swarm), pinning the version:

   ```bash
   curl -sSL https://dokploy.com/install.sh | sudo env DOKPLOY_VERSION=v0.32.3 sh
   ```

4. Open the panel at `http://<tailscale-ip>:3000`, create the admin account and enable two-factor authentication. The panel controls Docker, so it is as sensitive as root on the server.
5. From a computer outside your tailnet, check that ports 22, 3000 and 5432 do not answer.

## 2. PostgreSQL

1. Create a **PostgreSQL** database resource with the image `postgres:18-alpine`, database `postgres`, a superuser and a long password. One server holds the databases of every app; that initial database is only used for administration. The superuser may have any name: one other than `postgres` is less obvious to guess, and it is chosen when the database is created.
2. Set its external port to `5432` and deploy it. The port listens on every interface: only the provider's firewall keeps it private.

### A database and roles per app

Write a file **outside the repository**, without quotes around the values. Passwords go in connection URLs, so use hexadecimal ones (`openssl rand -hex 32`).

```
DB_SUPERUSER_URL=postgresql://<superuser>:<password>@<tailscale-ip>:5432/postgres?sslmode=disable
DB_NAME=myapp
DB_OWNER_USER=myapp_owner
DB_OWNER_PASSWORD=<password>
DB_APP_USER=myapp_api
DB_APP_PASSWORD=<password>
```

The database resource shows a connection URL for the superuser: check that its host is the Tailscale address, not the public one.

```bash
make db-provision env=/path/to/myapp.env
```

It creates the owner (runs migrations), the API's login role in `app_runtime` (subject to row-level security, [ADR-019](adr/ADR-019-row-level-security.md)) and a database no other app's roles can connect to. It can be run again, and never changes the password of an existing role. Delete the file afterwards.

### Migrations

Migrations run as the owner, from the workflows or your computer, never from the API container. Never point `migrate` at the app's database with the superuser, not even for `version`: it creates its `schema_migrations` table, which the owner then cannot read.

**By hand** (with the workflows, run nothing here: the first Deploy migrates the empty database):

```bash
make migrate-up MIGRATE_DATABASE_URL='postgresql://myapp_owner:<password>@<tailscale-ip>:5432/myapp?sslmode=disable'
```

Keep the variable **after** `make`: before it, the value of your local `.env` wins and the development database is migrated instead. `sslmode=disable` is required, and safe only because Tailscale encrypts the connection.

Keep each migration compatible with the version of the API already running, so the image can be rolled back without touching the schema.

## 3. Application

1. Add the registry in Dokploy under **Settings → Integrations → Registries** ([guide](https://docs.dokploy.com/docs/core/registry)). For GHCR:

   | Field | Value |
   | --- | --- |
   | Registry URL | `ghcr.io` |
   | Username | Your GitHub username |
   | Password | A GitHub token with only the `read:packages` scope, created under **Settings → Developer settings → Personal access tokens → Tokens (classic)**. GitHub's registry [does not accept fine-grained tokens](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) |

   Give the registry any name. Leave an image prefix, if asked, empty.

   **By hand**, also publish the image, built with `docker/Dockerfile`:

   ```bash
   docker build --platform linux/amd64 -f docker/Dockerfile --build-arg COMMIT=<commit> -t ghcr.io/<owner>/<repo>:<commit> .
   docker push ghcr.io/<owner>/<repo>:<commit>
   ```

2. Create an **Application** with the **Docker** source. **By hand**, give it that image, with the commit as the tag, never `latest`, so a previous version can be deployed again. With the workflows there is no image yet: enter `ghcr.io/<owner>/<repo>:initial` as a placeholder, which the first Deploy replaces.
3. Set the environment variables ([Configuration](../README.md#️-configuration)). Production needs at least:

   | Variable | Value |
   | --- | --- |
   | `API_ENV` | `production` |
   | `API_URL` | `https://<domain>` |
   | `DATABASE_URL` | `postgresql://myapp_api:<password>@<database internal host>:5432/myapp?sslmode=disable` |
   | `DB_MAX_CONNS` | `20`, so two instances fit in the role's limit of 40 while a deploy is in progress |
   | `JWT_SECRET` | `openssl rand -hex 32` |
   | `TRUSTED_PROXIES` | The subnet of the proxy network: `docker network inspect dokploy-network --format '{{(index .IPAM.Config 0).Subnet}}'` |
   | `CORS_ALLOWED_ORIGINS`, `OAUTH_CALLBACK_ALLOW_LIST` | `https://` origins and redirect URIs |
   | `RESEND_API_KEY`, `EMAIL_FROM`, `EMAIL_CHANGE_REVERT_URL`, `EMAIL_OAUTH_LINK_REVERT_URL` | Email delivery and frontend links |

   The database's internal host is shown on its resource. Inside the Docker network the port is always `5432`: the external port is only for connections from outside, through Tailscale.

   Do not set `MIGRATE_DATABASE_URL` here.
4. Point the domain's A record to the server and add the domain to the application with container port `8080`, HTTPS and Let's Encrypt.
5. In the application's **Advanced** tab, **Swarm** card → **Advanced service spec** ([Going Production](https://docs.dokploy.com/docs/core/applications/going-production)), set both explicitly, so a version that fails is replaced by the previous one:
   - **Health check:** in **Test**, one argument per row (**Add argument**): `CMD`, `wget`, `--spider`, `-q`, `http://localhost:8080/health`. Interval 30s, timeout 3s, start period 5s, 3 retries.
   - **Update config:** parallelism 1, failure action `rollback`, order `start-first`.
6. **By hand**, deploy and check `https://<domain>/ready`. With the workflows, leave the application undeployed: continue with the backups and then [section 6](#6-deploy-and-rollback-from-github).

To send telemetry, set the `OTEL_*` variables ([Observability](../README.md#-observability)) to your OTLP endpoint; the dashboards in `docker/grafana/dashboards/` can be imported into its Grafana.

### First admin

Sign up through the API, then on the server:

```bash
docker exec "$(docker ps -q -f name=<application service name> | head -n 1)" ./promote-admin you@example.com
```

## 4. Backups

1. Create an R2 bucket and an API token limited to it.
2. In Dokploy, add an **S3 destination** with that bucket and enable **Encrypt backups**, generating the key or supplying one of at least 16 characters. Save it in your password manager: without it the backups are lost. A saved key cannot be changed, and editing the destination (**Settings → S3 Destinations**) shows it again.
3. In the database resource, add a daily backup for **each app database**, with **Keep latest** `7`.
4. Restore one of them, as below, before you need to.

A copy outside Cloudflare (for example `rclone sync` from the bucket to Google Drive, on your computer) is optional.

## 5. Restore

**Do not use Dokploy's Restore button on an app database.** Its dumps carry no owners or privileges, so the restored tables would belong to the superuser and the API would lose its access and its row-level security.

Restore into a new database with new roles, and switch the application to it once it works. The same steps serve Dokploy's backups and the workflows'.

1. Download the backup from R2. It is encrypted: its name ends in `.bin`.
2. Write a file like the one of [provisioning](#a-database-and-roles-per-app), with new `DB_NAME`, `DB_OWNER_USER` and `DB_APP_USER`, and one more line:

   ```
   BACKUP_PASSWORD=<encryption key>
   ```

3. Restore it, with the file and the backup **outside the repository**:

   ```bash
   make db-restore env=/path/to/restore.env file=/path/to/backup.sql.gz.bin
   ```

   It provisions the database and its roles, decrypts the backup, restores it as the new owner and gives the API its privileges back. Only Docker is needed, and the decrypted dump is removed. It runs in one transaction: a failure leaves the database empty, so run it again. Running it again after it worked changes nothing, and it refuses a database that holds other data.

4. Change `DATABASE_URL` in the application to the new role and database, **save, click Deploy** and check `/ready`. If you restored into another database resource, change the host too, to its internal one, keeping port `5432`. Use the new owner in the migration URL and add a backup for the new database. Delete the file.

## 6. Deploy and rollback from GitHub

Two workflows, started by hand from `main`, replace the manual build, migration and deploy. **Deploy** tests, builds and pushes the image of the commit, backs up the database and migrates it when the commit has new migrations, then publishes the image and waits until `/ready` answers with that commit. If it never does, the application keeps the previous image. **Rollback** publishes the previous image again and, if you ask, reverts the migrations of the last release. It goes back one release only.

Releases are recorded as [deployments](https://docs.github.com/en/rest/deployments/deployments) of the repository, which is how a rollback knows what to undo: publishing from the panel leaves no record, and a rollback refuses to run over a commit it does not know.

### Setup

1. Copy `deploy/workflows/*.yml` to `.github/workflows/`. The scripts stay in `deploy/`.
2. In Tailscale, add a workload identity federation credential ([Tailscale GitHub Action](https://github.com/tailscale/github-action)) for GitHub with the tag `tag:ci` and the subject of the repository's `main` branch, and let `tag:ci` reach only ports 3000 and 5432 of the server. Repositories created, renamed or transferred after July 15, 2026 put the owner and repository ids in the [subject](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/); this command prints it (drop the `@<id>` parts for an older repository):

   ```bash
   gh api repos/<owner>/<repo> --jq '"repo:\(.owner.login)@\(.owner.id)/\(.name)@\(.id):ref:refs/heads/main"'
   ```

3. In Dokploy, [create an API key](https://docs.dokploy.com/docs/api) limited to the application's project, with permission to **create services** (needed to change the image), and leave the rate limit fields blank. Permissions cannot be edited later.
4. Create a token limited to the backup bucket, and a backup password. The guide uses Cloudflare R2, but the workflows accept any S3-compatible storage.
5. Add these as **repository** secrets and variables (Settings → Secrets and variables → Actions):

   | Secret | Value |
   | --- | --- |
   | `TS_OIDC_CLIENT_ID`, `TS_OIDC_AUDIENCE` | From the Tailscale credential |
   | `DOKPLOY_URL` | `http://<tailscale-ip>:3000` |
   | `DOKPLOY_API_KEY`, `DOKPLOY_APPLICATION_ID` | The key, and the id in the application's panel URL |
   | `MIGRATE_DATABASE_URL` | `postgresql://myapp_owner:<password>@<tailscale-ip>:5432/myapp?sslmode=disable`, with the password URL-encoded |
   | `S3_ENDPOINT`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | The storage's endpoint (R2: `https://<account id>.r2.cloudflarestorage.com`) and the token |
   | `BACKUP_PASSWORD` | Encrypts the pre-migration backups: without it they are lost. It can be the same key as Dokploy's **Encrypt backups** |

   | Variable | Value |
   | --- | --- |
   | `API_URL` | `https://<domain>` |
   | `S3_BUCKET` | The bucket name |
   | `S3_PROVIDER` | Optional: the [`rclone` provider](https://rclone.org/s3/) when it is not `Cloudflare`, such as `AWS` or `Other` |
   | `S3_REGION` | Optional: the region, for storages that require one |

Then run **Actions → Deploy → Run workflow**.

### Rules

- Keep each migration compatible with the version already running: it runs before the new image is published.
- Never delete, rename or renumber an applied migration.
- A migration that fails leaves the database **dirty** and stops the releases. Check what it changed, fix it by hand, then `migrate force <version>`.
- A workflow that gave up waiting, or that was cancelled, does not cancel the deploy on Dokploy. Check the `X-Commit` header of `/ready` before running it again.
- Keep the previous image in GHCR: a rollback publishes it. The images are under the **Packages** tab of your GitHub profile, next to **Repositories** and **Projects**, not under **Settings**.
- The workflows are tied to how Dokploy behaves: pin its version and run a deploy and a rollback after each update.

### Restore a pre-migration backup

The 7 newest are kept under `<repo>/pre-migration/`, encrypted like Dokploy's backups. Follow [Restore](#5-restore), downloading the file from that folder and using `BACKUP_PASSWORD` as the encryption key.

## Accepted risks

Any container on `dokploy-network` can reach the API directly and send a forged `X-Forwarded-For`. Run only applications you trust on the server. The others are listed in [ADR-013](adr/ADR-013-production-deployment.md).
