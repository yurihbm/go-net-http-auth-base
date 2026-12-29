package postgres

import (
	"context"
	"io"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	testContainerPg "github.com/testcontainers/testcontainers-go/modules/postgres"
)

const provisionScriptPath = "/tmp/provision.sh"

type provisionedApp struct {
	db            string
	owner         string
	ownerPassword string
	apiUser       string
	apiPassword   string
}

func (a provisionedApp) env() []string {
	return []string{
		"DB_NAME=" + a.db,
		"DB_OWNER=" + a.owner,
		"DB_OWNER_PASSWORD=" + a.ownerPassword,
		"APP_DB_USER=" + a.apiUser,
		"APP_DB_PASSWORD=" + a.apiPassword,
	}
}

func provision(t *testing.T, container *testContainerPg.PostgresContainer, app provisionedApp) (int, string) {
	t.Helper()

	code, output, err := container.Exec(context.Background(), []string{"sh", provisionScriptPath}, tcexec.WithEnv(app.env()), tcexec.Multiplexed())
	require.NoError(t, err)
	text, err := io.ReadAll(output)
	require.NoError(t, err)
	return code, string(text)
}

func TestProvisionScript(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	container, err := runTestPostgresContainer(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, testcontainers.TerminateContainer(container)) })

	require.NoError(t, container.CopyFileToContainer(ctx, filepath.Join("..", "docker", "postgres", "provision.sh"), provisionScriptPath, 0o755))

	adminURL, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	urlFor := func(user, password, db string) string {
		u, err := url.Parse(adminURL)
		require.NoError(t, err)
		u.User = url.UserPassword(user, password)
		u.Path = "/" + db
		return u.String()
	}

	appA := provisionedApp{db: "app_a", owner: "app_a_owner", ownerPassword: "owner'a", apiUser: "app_a_api", apiPassword: "api'a"}
	appB := provisionedApp{db: "app_b", owner: "app_b_owner", ownerPassword: "ownerb", apiUser: "app_b_api", apiPassword: "apib"}

	t.Run("success - provisions each app and is idempotent", func(t *testing.T) {
		for _, app := range []provisionedApp{appA, appB, appA, appB} {
			code, output := provision(t, container, app)
			require.Zero(t, code, output)
		}
	})

	t.Run("success - a non-superuser owner migrates and the api role is accepted", func(t *testing.T) {
		for _, app := range []provisionedApp{appA, appB} {
			require.NoError(t, runTestMigrations(urlFor(app.owner, app.ownerPassword, app.db)))

			pool, err := pgxpool.New(ctx, urlFor(app.apiUser, app.apiPassword, app.db))
			require.NoError(t, err)
			defer pool.Close()

			assert.NoError(t, EnsureRuntimeRole(ctx, pool))
			_, err = pool.Exec(ctx, "SELECT 1 FROM users")
			assert.NoError(t, err)
		}
	})

	t.Run("error - a role cannot connect to another app's database", func(t *testing.T) {
		for _, target := range []string{
			urlFor(appA.apiUser, appA.apiPassword, appB.db),
			urlFor(appA.owner, appA.ownerPassword, appB.db),
			urlFor(appB.apiUser, appB.apiPassword, appA.db),
		} {
			conn, err := pgx.Connect(ctx, target)
			if err == nil {
				_ = conn.Close(ctx)
			}
			assert.ErrorContains(t, err, "permission denied for database")
		}
	})

	rejected := map[string]struct {
		app     provisionedApp
		message string
	}{
		"error - database owned by another role": {
			app:     provisionedApp{db: appA.db, owner: "intruder", ownerPassword: "x", apiUser: "intruder_api", apiPassword: "x"},
			message: "is owned by another role",
		},
		"error - api role of another app": {
			app:     provisionedApp{db: "app_c", owner: "app_c_owner", ownerPassword: "x", apiUser: appA.apiUser, apiPassword: "x"},
			message: "already has access to another database",
		},
		"error - superuser as owner": {
			app:     provisionedApp{db: "app_c", owner: testDBUser, ownerPassword: "x", apiUser: "app_c_api", apiPassword: "x"},
			message: "must not be a superuser",
		},
		"error - owner and api user are the same role": {
			app:     provisionedApp{db: "app_c", owner: "app_c", ownerPassword: "x", apiUser: "app_c", apiPassword: "x"},
			message: "must be different roles",
		},
		"error - missing variable": {
			app:     provisionedApp{db: "app_c", owner: "app_c_owner", ownerPassword: "x", apiUser: "app_c_api"},
			message: "APP_DB_PASSWORD is required",
		},
	}
	for name, tc := range rejected {
		t.Run(name, func(t *testing.T) {
			code, output := provision(t, container, tc.app)

			assert.NotZero(t, code)
			assert.Contains(t, output, tc.message)
		})
	}
}
