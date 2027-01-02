ifneq (,$(wildcard .env))
	include .env
# make keeps quotes as part of the value, so strip them to accept VAR="x" and VAR=x alike
ENV_VARS := $(shell sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}\([A-Za-z_][A-Za-z0-9_]*\)[[:space:]]*=.*/\2/p' .env)
$(foreach var,$(ENV_VARS),$(eval $(var) := $(subst ',,$(subst ",,$($(var))))))
	export
endif

# Optional settings of the tests (.env.test.example), which read no file
# themselves. Loaded after .env, so they win over it.
ifneq (,$(wildcard .env.test))
	include .env.test
	export TEST_DB_PORT_START TEST_DB_PORT_END
endif

AIR_VERSION = v1.65.3
SQLC_VERSION = v1.31.1
GOLANG_MIGRATE_VERSION = v4.19.1
SWAG_VERSION = v2.0.0-rc6

.PHONY: install-tools \
	install-air \
	install-migrate \
	install-sqlc \
	install-swag \
	tidy \
	setup \
	hooks \
	build \
	migrate-create \
	promote-admin \
	rename \
	migrate-up \
	db-app-user \
	db-provision \
	db-restore \
	migrate-down \
	sqlc-gen \
	openapi-gen \
	test-cover \
	show-cover \
	test-e2e \
	check

install-tools: install-air install-migrate install-sqlc install-swag

install-air:
	go install github.com/air-verse/air@$(AIR_VERSION)

install-migrate:
	go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@$(GOLANG_MIGRATE_VERSION)

install-sqlc:
	go install github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION)

install-swag:
	go install github.com/swaggo/swag/v2/cmd/swag@$(SWAG_VERSION)

tidy:
	go mod tidy

# Filters out packages that should be excluded from coverage
PACKAGES=$(shell go list ./... | grep -v -E 'postgres|domain|mocks|config|logger|cmd|docs')

test-cover:
	@echo "Running tests with coverage exclusions..."
	go test -race -coverpkg=$(shell echo $(PACKAGES) | tr " " ",") -coverprofile=coverage.out $(PACKAGES)
	@echo "Coverage report generated: coverage.out"

show-cover: test-cover
	go tool cover -func=coverage.out

# Run the E2E suite against an ephemeral PostgreSQL container (requires Docker)
test-e2e:
	@echo "Running E2E tests..."
	go test -count=1 -race ./internal/tests/e2e/...

setup: install-tools tidy

# Enable the versioned git hooks (opt-in, changes this clone's core.hooksPath)
hooks:
	git config core.hooksPath .githooks

# Build application binary (override with make build GOOS=darwin GOARCH=arm64)
build: GOOS ?= linux
build: GOARCH ?= amd64
build:
	@echo "Building application binary..."
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -o bin/app ./cmd/api
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -o bin/promote-admin ./cmd/promote-admin

# Create a new database migration
migrate-create:
	@if [ -z "$(name)" ]; then \
		echo "Error: name variable is required. Usage: make migrate-create name=your_migration_name"; \
		exit 1; \
	fi
	@echo ">> Creating a new database migration: $(name)"
	migrate create -ext sql -dir postgres/migrations -seq $(name)

# Rebrand the template (module path, project name and title)
rename:
	@if [ -z "$(module)" ] || [ -z "$(name)" ] || [ -z "$(title)" ]; then \
		echo "Error: module, name and title are required. Usage: make rename module=github.com/acme/foo name=foo title=\"Foo API\""; \
		exit 1; \
	fi
	go run ./tools/rename -module "$(module)" -name "$(name)" -title "$(title)"

# Promote an existing user to admin
promote-admin:
	@if [ -z "$(email)" ]; then \
		echo "Error: email variable is required. Usage: make promote-admin email=user@example.com"; \
		exit 1; \
	fi
	go run ./cmd/promote-admin $(email)

# Run database migrations
migrate-up:
	@echo "Running database migrations..."
	migrate -database $(MIGRATE_DATABASE_URL) -path postgres/migrations up

# Create the API's database login role (APP_DB_USER, member of app_runtime) in
# the dev database. The init script does this when the volume is created; run
# it once for a volume created before the role existed (ADR-019).
db-app-user:
	docker compose --env-file .env -f docker/docker-compose.dev.yaml exec -T db sh /docker-entrypoint-initdb.d/01-app-user.sh

# Create an app's database and roles on a remote PostgreSQL server, connected as
# its superuser (docs/DEPLOY.md). env is a file outside the repository, without
# quotes around the values, so nothing from .env reaches the server.
db-provision:
	@if [ -z "$(env)" ]; then \
		echo "Error: env variable is required. Usage: make db-provision env=<file>"; \
		exit 1; \
	fi
	@if ! grep -q '^DB_SUPERUSER_URL=.' "$(env)"; then \
		echo "Error: $(env) must set DB_SUPERUSER_URL, the server to provision"; \
		exit 1; \
	fi
	docker run --rm -i --env-file "$(env)" postgres:18-alpine sh -s < docker/postgres/provision.sh

db-restore:
	@if [ -z "$(env)" ] || [ -z "$(file)" ]; then \
		echo "Error: env and file are required. Usage: make db-restore env=<file> file=<backup>.bin"; \
		exit 1; \
	fi
	@sh docker/postgres/db-restore.sh "$(env)" "$(file)"

# Run last database migration
migrate-down:
	@echo "Reverting last database migration..."
	migrate -database $(MIGRATE_DATABASE_URL) -path postgres/migrations down 1

# Generate code with sqlc
sqlc-gen:
	@echo "Generating code with sqlc..."
	DATABASE_URL=$(MIGRATE_DATABASE_URL) sqlc generate

# Run every pre-PR check: build, vet, lint, full tests (Docker) and generated code drift.
# sqlc needs a database with the schema, so the drift check uses a throwaway PostgreSQL container, like the sqlc-drift CI job.
check:
	go build ./...
	go vet ./...
	golangci-lint run ./...
	go test ./...
	$(MAKE) openapi-gen
	git diff --exit-code -- docs/openapi
	@echo "Checking sqlc generated code..."
	@set -e; \
	container=$$(docker run -d --rm -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=sqlc -p 127.0.0.1::5432 postgres:18-alpine); \
	trap 'docker stop $$container >/dev/null' EXIT; \
	for i in $$(seq 30); do docker exec $$container pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done; \
	url="postgres://postgres:postgres@$$(docker port $$container 5432/tcp | head -n 1)/sqlc?sslmode=disable"; \
	migrate -database "$$url" -path postgres/migrations up; \
	DATABASE_URL="$$url" sqlc diff

# Generate the OpenAPI 3.1 spec from the handler annotations. No docs.go: the
# JSON is embedded by docs/openapi/embed.go (ADR-020)
openapi-gen:
	@echo "Generating the OpenAPI spec..."
	go mod download # swag v2 fails on a cold module cache
	swag init -g main.go -d ./cmd/api,./internal/controllers,./internal/api,./internal/domain -o docs/openapi --v3.1 --requiredByDefault --outputTypes json,yaml
	mv docs/openapi/swagger.json docs/openapi/openapi.json # swag v2 has no file name option
	mv docs/openapi/swagger.yaml docs/openapi/openapi.yaml
