package postgres

import (
	"context"
	"io"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"golang.org/x/crypto/bcrypt"
)

// TestSeedScript runs what a deploy with RESET_DB does (deploy/run.sh).
func TestSeedScript(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	container, err := runTestPostgresContainer(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, testcontainers.TerminateContainer(container)) })

	for source, target := range map[string]string{
		filepath.Join("..", "docker", "postgres", "provision.sh"): provisionScriptPath,
		filepath.Join("..", "deploy", "reset.sql"):                "/tmp/reset.sql",
		"seed.sql": "/tmp/seed.sql",
	} {
		require.NoError(t, container.CopyFileToContainer(ctx, source, target, 0o755))
	}
	code, output := provision(t, container, "app", "app_owner", "app_api")
	require.Zero(t, code, output)

	adminURL, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	urlFor := func(role string) string {
		u, err := url.Parse(adminURL)
		require.NoError(t, err)
		u.User = url.UserPassword(role, provisionPassword(role))
		u.Path = "/app"
		return u.String()
	}

	// The flags of deploy/run.sh, connected as the owner inside the container.
	psql := func(t *testing.T, file string, env ...string) {
		t.Helper()
		ownerURL := url.URL{Scheme: "postgresql", User: url.UserPassword("app_owner", provisionPassword("app_owner")), Host: "localhost:5432", Path: "/app"}
		code, output, err := container.Exec(ctx,
			[]string{"psql", "-q", "-1", "-v", "ON_ERROR_STOP=1", "-f", file, ownerURL.String()},
			tcexec.WithEnv(env), tcexec.Multiplexed())
		require.NoError(t, err)
		text, err := io.ReadAll(output)
		require.NoError(t, err)
		require.Zero(t, code, string(text))
	}

	connect := func(t *testing.T, role string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(ctx, urlFor(role))
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, conn.Close(ctx)) })
		return conn
	}

	reset := func(t *testing.T, env ...string) {
		t.Helper()
		psql(t, "/tmp/reset.sql")
		require.NoError(t, runTestMigrations(urlFor("app_owner")))
		psql(t, "/tmp/seed.sql", env...)
	}

	require.NoError(t, runTestMigrations(urlFor("app_owner")))

	t.Run("success - creates an admin who owns a personal organization", func(t *testing.T) {
		_, err := connect(t, "app_owner").Exec(ctx, "CREATE TABLE leftover (id int)")
		require.NoError(t, err)
		// a space and a quote check how the values reach the statement
		password := "pass word'1"

		reset(t, "SEED_ADMIN_EMAIL=admin@example.com", "SEED_ADMIN_PASSWORD="+password)

		owner := connect(t, "app_owner")
		var hash, role, organization, member string
		require.NoError(t, owner.QueryRow(ctx, `SELECT u.password_hash, u.role, o.name, m.role
			FROM users u
			JOIN organizations o ON o.personal_owner_uuid = u.uuid
			JOIN organization_members m ON m.organization_uuid = o.uuid AND m.user_uuid = u.uuid
			WHERE u.email = 'admin@example.com'`).Scan(&hash, &role, &organization, &member))
		assert.NoError(t, bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)))
		assert.Equal(t, []string{"admin", "Admin", "owner"}, []string{role, organization, member})
		var leftover *string
		require.NoError(t, owner.QueryRow(ctx, "SELECT to_regclass('public.leftover')::text").Scan(&leftover))
		assert.Nil(t, leftover)

		// the reset schema still serves the API
		var users int
		require.NoError(t, connect(t, "app_api").QueryRow(ctx, "SELECT count(*) FROM users").Scan(&users))
		assert.Equal(t, 1, users)
	})

	t.Run("success - creates no admin without the credentials", func(t *testing.T) {
		for _, env := range [][]string{nil, {"SEED_ADMIN_EMAIL=", "SEED_ADMIN_PASSWORD="}} {
			reset(t, env...)

			var users int
			require.NoError(t, connect(t, "app_owner").QueryRow(ctx, "SELECT count(*) FROM users").Scan(&users))
			assert.Zero(t, users)
		}
	})
}
