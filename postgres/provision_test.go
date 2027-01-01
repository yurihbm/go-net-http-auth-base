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

// The quote checks that the script escapes passwords.
func provisionPassword(role string) string {
	return role + "'pw"
}

func provision(t *testing.T, container *testContainerPg.PostgresContainer, db, owner, apiUser string, extraEnv ...string) (int, string) {
	t.Helper()

	env := append([]string{
		"DB_NAME=" + db,
		"DB_OWNER=" + owner,
		"DB_OWNER_PASSWORD=" + provisionPassword(owner),
		"APP_DB_USER=" + apiUser,
		"APP_DB_PASSWORD=" + provisionPassword(apiUser),
	}, extraEnv...)
	code, output, err := container.Exec(context.Background(), []string{"sh", provisionScriptPath}, tcexec.WithEnv(env), tcexec.Multiplexed())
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
	admin, err := pgx.Connect(ctx, adminURL)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, admin.Close(ctx)) })

	urlFor := func(role, db string) string {
		u, err := url.Parse(adminURL)
		require.NoError(t, err)
		u.User = url.UserPassword(role, provisionPassword(role))
		u.Path = "/" + db
		return u.String()
	}

	t.Run("success - provisions each app and is idempotent", func(t *testing.T) {
		for _, app := range []string{"app_a", "app_b", "app_a", "app_b"} {
			code, output := provision(t, container, app, app+"_owner", app+"_api")
			require.Zero(t, code, output)
		}
	})

	// make db-provision reaches a remote server this way. The container's own
	// address is used because loopback connections are trusted without a password.
	superuserURL := func(user, password string) string {
		ip, err := container.ContainerIP(ctx)
		require.NoError(t, err)
		u := url.URL{Scheme: "postgresql", User: url.UserPassword(user, password), Host: ip + ":5432", Path: "/postgres", RawQuery: "sslmode=disable"}
		return "SUPERUSER_DATABASE_URL=" + u.String()
	}

	t.Run("success - provisions through the superuser URL", func(t *testing.T) {
		code, output := provision(t, container, "app_tcp", "app_tcp_owner", "app_tcp_api", superuserURL(testDBUser, testDBPassword))
		require.Zero(t, code, output)

		code, output = provision(t, container, "app_tcp", "app_tcp_owner", "app_tcp_api", superuserURL(testDBUser, "wrong"))
		assert.NotZero(t, code)
		assert.Contains(t, output, "password authentication failed")
	})

	t.Run("success - the superuser can have another name", func(t *testing.T) {
		_, err := admin.Exec(ctx, "CREATE ROLE root_admin SUPERUSER LOGIN PASSWORD 'root@pw'")
		require.NoError(t, err)

		code, output := provision(t, container, "app_root", "app_root_owner", "app_root_api", superuserURL("root_admin", "root@pw"))

		require.Zero(t, code, output)
	})

	t.Run("success - a non-superuser owner migrates and the api role is accepted", func(t *testing.T) {
		for _, app := range []string{"app_a", "app_b"} {
			require.NoError(t, runTestMigrations(urlFor(app+"_owner", app)))

			pool, err := pgxpool.New(ctx, urlFor(app+"_api", app))
			require.NoError(t, err)
			defer pool.Close()

			assert.NoError(t, EnsureRuntimeRole(ctx, pool))
			_, err = pool.Exec(ctx, "SELECT 1 FROM users")
			assert.NoError(t, err)
		}
	})

	t.Run("success - limits the connections of each role", func(t *testing.T) {
		for role, expected := range map[string]int{"app_a_owner": 5, "app_a_api": 40} {
			var limit int
			require.NoError(t, admin.QueryRow(ctx, "SELECT rolconnlimit FROM pg_roles WHERE rolname = $1", role).Scan(&limit))
			assert.Equal(t, expected, limit, role)
		}
	})

	t.Run("error - a role cannot connect outside its app's database", func(t *testing.T) {
		for role, databases := range map[string][]string{
			"app_a_api":   {"app_b", "postgres", "template1"},
			"app_a_owner": {"app_b", "postgres", "template1"},
			"app_b_api":   {"app_a"},
			"app_b_owner": {"app_a"},
		} {
			for _, db := range databases {
				conn, err := pgx.Connect(ctx, urlFor(role, db))
				if err == nil {
					_ = conn.Close(ctx)
				}
				assert.ErrorContains(t, err, "permission denied for database", "%s on %s", role, db)
			}
		}
	})

	_, err = admin.Exec(ctx, "CREATE ROLE member_api LOGIN; GRANT app_a_owner TO member_api; CREATE ROLE creator CREATEDB")
	require.NoError(t, err)

	rejected := map[string]struct {
		db, owner, apiUser, message string
	}{
		"error - database owned by another role":       {"app_a", "intruder", "intruder_api", "is owned by another role"},
		"error - api role of another app":              {"app_c", "app_c_owner", "app_a_api", "already has access to another database"},
		"error - superuser as owner":                   {"app_c", testDBUser, "app_c_api", "must not be a superuser"},
		"error - role that creates databases":          {"app_c", "creator", "app_c_api", "must not be a superuser"},
		"error - member of another role":               {"app_c", "app_c_owner", "member_api", "is a member of"},
		"error - owner and api user are the same role": {"app_c", "app_c", "app_c", "must be different roles"},
	}
	for name, tc := range rejected {
		t.Run(name, func(t *testing.T) {
			code, output := provision(t, container, tc.db, tc.owner, tc.apiUser)

			assert.NotZero(t, code)
			assert.Contains(t, output, tc.message)
		})
	}

	t.Run("success - a rejected app gets no database", func(t *testing.T) {
		var exists bool
		require.NoError(t, admin.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_database WHERE datname = 'app_c')").Scan(&exists))
		assert.False(t, exists)
	})
}
