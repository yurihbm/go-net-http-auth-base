# Deploy

Production runs the API image on [Dokploy](https://docs.dokploy.com) in a VPS, with PostgreSQL as a Dokploy database ([ADR-013](adr/ADR-013-production-deployment.md)). The template is never deployed itself: follow this guide in a project created from it, after [leaving the template phase](../README.md#leaving-the-template-phase), so that applied migrations are never edited.

You need a VPS (Ubuntu LTS, `amd64`), a domain, a [Tailscale](https://tailscale.com) account, a [Cloudflare R2](https://developers.cloudflare.com/r2/) bucket and a password manager. Keep every password and key generated below in the password manager, not on the server only.

Versions are published by the GitHub workflow of [section 6](#6-deploy-and-rollback-from-github), which builds, migrates and deploys, the first time included. Without it, see [publishing by hand](#publishing-by-hand).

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

Copy [`.env.provision.example`](../.env.provision.example) **outside the repository** and fill it in, without quotes around the values. Passwords go in connection URLs, so use hexadecimal ones (`openssl rand -hex 32`).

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

Migrations run as the owner, from the workflow or your computer, never from the API container. Never point `migrate` at the app's database with the superuser, not even for `version`: it creates its `schema_migrations` table, which the owner then cannot read.

Keep each migration [compatible](#rules) with the version of the API already running, so the image can be rolled back without touching the schema.

## 3. Application

1. Add the registry in Dokploy under **Settings → Integrations → Registries** ([guide](https://docs.dokploy.com/docs/core/registry)). For GHCR:

   | Field | Value |
   | --- | --- |
   | Registry URL | `ghcr.io` |
   | Username | Your GitHub username |
   | Password | A GitHub token with only the `read:packages` scope, created under **Settings → Developer settings → Personal access tokens → Tokens (classic)**. GitHub's registry [does not accept fine-grained tokens](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) |

   Give the registry any name. Leave an image prefix, if asked, empty.

2. Create an **Application** with the **Docker** source. There is no image yet: enter `ghcr.io/<owner>/<repo>:initial` as a placeholder, which the first deploy replaces.
3. Set the environment variables, starting from [`.env.production.example`](../.env.production.example) ([Configuration](../README.md#️-configuration)). Production needs at least:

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
6. Leave the application undeployed: continue with the backups and then [section 6](#6-deploy-and-rollback-from-github).

To send telemetry, set the `OTEL_*` variables ([Observability](../README.md#-observability)) to your OTLP endpoint; the dashboards in `docker/grafana/dashboards/` can be imported into its Grafana.

### In the panel

- **Deploy** publishes the configured image again with the current variables: click it after changing them. In an emergency, setting the image tag to a previous commit and clicking Deploy puts that version back, without touching the schema.
- Leave **Autodeploy** and Dokploy's **Rollbacks** off. The first would publish a version before its migration ran, and neither records the release or reverts the database.
- Under **Settings → Notifications**, choose a channel (email, Telegram, Discord and [others](https://docs.dokploy.com/docs/core/overview)) and the events: failed deploys and database backups at least. For email through Gmail, use `smtp.gmail.com` with an [app password](https://support.google.com/accounts/answer/185833), preferably of an account kept for this, since the password is stored on the server.
- The application's **Monitoring** tab shows CPU, memory, disk and network.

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

The workflow takes no backup of its own. Before a migration or a rollback that can lose data, run the database's backup by hand in Dokploy: otherwise you can only go back to the last daily one.

A copy outside Cloudflare (for example `rclone sync` from the bucket to Google Drive, on your computer) is optional.

## 5. Restore

**Do not use Dokploy's Restore button on an app database.** Its dumps carry no owners or privileges, so the restored tables would belong to the superuser and the API would lose its access and its row-level security.

Restore into a new database with new roles, and switch the application to it once it works.

1. Download the backup from R2. It is encrypted: its name ends in `.bin`.
2. Copy [`.env.restore.example`](../.env.restore.example) outside the repository and fill it in: new `DB_NAME`, `DB_OWNER_USER` and `DB_APP_USER`, and the encryption key in `BACKUP_PASSWORD`.

3. Restore it, with the file and the backup **outside the repository**:

   ```bash
   make db-restore env=/path/to/restore.env file=/path/to/backup.sql.gz.bin
   ```

   It provisions the database and its roles, decrypts the backup, restores it as the new owner and gives the API its privileges back. Only Docker is needed, and the decrypted dump is removed. It runs in one transaction: a failure leaves the database empty, so run it again. Running it again after it worked changes nothing, and it refuses a database that holds other data.

4. Change `DATABASE_URL` in the application to the new role and database, **save, click Deploy** and check `/ready`. If you restored into another database resource, change the host too, to its internal one, keeping port `5432`. Use the new owner in the migration URL and add a backup for the new database. Delete the file.

## 6. Deploy and rollback from GitHub

One workflow, **Release**, started by hand, builds, migrates and deploys. In `deploy` mode it tests, builds and pushes the image of the commit, migrates the database when the commit has new migrations, then publishes the image and waits until `/ready` answers with that commit. If it never does, the application keeps the previous image. In `rollback` mode it publishes the previous image again and, if you ask, reverts the migrations of the last release. It goes back one release only.

Releases are recorded as [deployments](https://docs.github.com/en/rest/deployments/deployments) of the repository, which is how a rollback knows what to undo: publishing from the panel leaves no record, and a rollback refuses to run over a commit it does not know.

### Setup

1. Copy `deploy/workflows/release.yml` to `.github/workflows/`. The scripts stay in `deploy/`.
2. In Tailscale, add a workload identity federation credential ([Tailscale GitHub Action](https://github.com/tailscale/github-action)) for GitHub with the tag `tag:ci` and the subject of the repository's `main` branch, and let `tag:ci` reach only ports 3000 and 5432 of the server. Repositories created, renamed or transferred after July 15, 2026 put the owner and repository ids in the [subject](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/); this command prints it (drop the `@<id>` parts for an older repository):

   ```bash
   gh api repos/<owner>/<repo> --jq '"repo:\(.owner.login)@\(.owner.id)/\(.name)@\(.id):ref:refs/heads/main"'
   ```

3. In Dokploy, [create an API key](https://docs.dokploy.com/docs/api) limited to the application's project, with permission to **create services** (needed to change the image), and leave the rate limit fields blank. Permissions cannot be edited later.
4. Add these as **repository** secrets and variables (Settings → Secrets and variables → Actions); [`.env.ci.example`](../.env.ci.example) lists them all, including those of [environments](#environments-optional):

   | Secret | Value |
   | --- | --- |
   | `DOKPLOY_API_KEY` | The key |
   | `MIGRATE_DATABASE_URL` | `postgresql://myapp_owner:<password>@<tailscale-ip>:5432/myapp?sslmode=disable`, with the password URL-encoded |

   | Variable | Value |
   | --- | --- |
   | `TS_OIDC_CLIENT_ID`, `TS_OIDC_AUDIENCE` | From the Tailscale credential |
   | `DOKPLOY_URL` | `http://<tailscale-ip>:3000` |
   | `DOKPLOY_APPLICATION_ID` | The value of `service=` in the URL of the application's page in the panel |
   | `API_URL` | `https://<domain>`, like the application's variable of the same name |

Then run **Actions → Release → Run workflow**, from `main`, leaving `environment` empty.

### Environments (optional)

To run more than one instance, such as production, staging and a throwaway development one, create a [GitHub environment](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) for each and choose it in the workflow's form. GitHub documents environments in private repositories as a feature of the Pro and Team plans.

1. Match them by name with the environments of the Dokploy project. Name the production one `production`: releases made without an environment belong to it.
2. Give each its own application, database and roles (`make db-provision`), domain, API key and Tailscale credential. The subject of that credential ends in `:environment:<name>` instead of `:ref:refs/heads/main`.
3. In each environment, set its **deployment branches**: `main` for production, for example, and any branch for development. The workflow only requires `main` when no environment is chosen, so an environment without this rule releases any branch.
4. Move the secrets and variables of the tables above from the repository to each environment. A value an environment lacks is taken from the repository, which would point a release at another environment's application or database.

Every environment shares the server. Code of any branch deployed to development runs beside production, on the same Docker network ([accepted risks](#accepted-risks)).

#### A database that resets on every deploy

For a development environment where branches with different migrations take turns, add the variable `RESET_DB` = `true` **to that environment**. Each deploy then erases the database, runs the migrations from the start and runs `postgres/seed.sql` of the commit. Add the secrets `SEED_ADMIN_EMAIL` and `SEED_ADMIN_PASSWORD` to have an admin after each reset; its URL is public, so use a strong password. The workflow refuses to reset an environment named `production` or `prod`, and a run without an environment.

### Rules

- Keep each migration compatible with the version already running: it runs before the new image is published, and a rollback brings the previous version back over the newer schema. Remove or rename a column in two releases: first deploy code that no longer uses it, then the migration that drops it. `/health` does not notice a missing column.
- Reverting the migrations of a release runs its `.down.sql` files, which recreate a dropped column empty.
- Never delete, rename or renumber an applied migration.
- A migration that fails leaves the database **dirty** and stops the releases. Check what it changed, fix it by hand, then `migrate force <version>`.
- A workflow that gave up waiting, or that was cancelled, does not cancel the deploy on Dokploy. Check the `X-Commit` header of `/ready` before running it again.
- Keep the previous image in GHCR: a rollback publishes it. The images are under the **Packages** tab of your GitHub profile, next to **Repositories** and **Projects**, not under **Settings**.
- The workflow is tied to how Dokploy behaves: pin its version and run a deploy and a rollback after each update.

### A backup before each migration (optional)

When a day of data is too much to lose, have `deploy/run.sh` take a backup before `migrate up` and before `migrate goto`, in the format of Dokploy's so [Restore](#5-restore) handles it:

1. Dump with `pg_dump -Fc --no-acl --no-owner` from the `postgres:18-alpine` image, check the dump with `pg_restore -f /dev/null`, and `gzip` it.
2. Upload it with [`rclone`](https://rclone.org/crypt/) through a `crypt` remote over the bucket, with the encryption key as its password and `--crypt-filename-encryption off --crypt-directory-name-encryption=false`. Pin a current `rclone` in the workflow: R2 rejected uploads from the 1.60 of Ubuntu's packages.
3. Add the storage's credentials and the encryption key as secrets of the workflow, and delete old backups so the bucket does not grow without bound.

## Publishing by hand

Without the workflow, after sections 1 to 5:

1. Build and push the image, with the commit as the tag, never `latest`, so a previous version can be deployed again:

   ```bash
   docker build --platform linux/amd64 -f docker/Dockerfile --build-arg COMMIT=<commit> -t ghcr.io/<owner>/<repo>:<commit> .
   docker push ghcr.io/<owner>/<repo>:<commit>
   ```

2. Migrate:

   ```bash
   make migrate-up MIGRATE_DATABASE_URL='postgresql://myapp_owner:<password>@<tailscale-ip>:5432/myapp?sslmode=disable'
   ```

   Keep the variable **after** `make`: before it, the value of your local `.env` wins and the development database is migrated instead. `sslmode=disable` is required, and safe only because Tailscale encrypts the connection.

3. Set the application's image to that tag, click **Deploy** and check `https://<domain>/ready`.

## Accepted risks

Any container on `dokploy-network` can reach the API directly and send a forged `X-Forwarded-For`. Run only applications you trust on the server. The others are listed in [ADR-013](adr/ADR-013-production-deployment.md).
