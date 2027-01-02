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

// Every owner and privilege a restore has to bring back, with the owner role of
// the app replaced by a placeholder so two apps can be compared. Objects of
// extensions belong to the superuser in both and are left out.
const privilegesQuery = `
WITH acl(object, owner, privileges) AS (
	SELECT 'relation ' || c.relname, pg_get_userbyid(c.relowner), c.relacl
	FROM pg_class c
	WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'S', 'v', 'm')
	UNION ALL
	SELECT 'function ' || p.oid::regprocedure::text, pg_get_userbyid(p.proowner), p.proacl
	FROM pg_proc p
	WHERE p.pronamespace = 'public'::regnamespace
		AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')
	UNION ALL
	SELECT 'schema public', pg_get_userbyid(n.nspowner), n.nspacl
	FROM pg_namespace n WHERE n.nspname = 'public'
	UNION ALL
	SELECT 'default ' || d.defaclobjtype::text, pg_get_userbyid(d.defaclrole), d.defaclacl
	FROM pg_default_acl d
)
SELECT replace(format('%s owner=%s acl=%s', object, owner,
	(SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(privileges) a)), $1, '<owner>')
FROM acl
ORDER BY 1`

func execInContainer(t *testing.T, container *testContainerPg.PostgresContainer, env []string, cmd ...string) {
	t.Helper()

	code, output, err := container.Exec(context.Background(), cmd, tcexec.WithEnv(env), tcexec.Multiplexed())
	require.NoError(t, err)
	text, err := io.ReadAll(output)
	require.NoError(t, err)
	require.Zero(t, code, string(text))
}

// A dump taken with --no-owner and --no-acl, as Dokploy's backups are, brings no
// privileges back: restore-grants.sql has to put back what the migrations grant.
func TestRestoreGrantsScript(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	container, err := runTestPostgresContainer(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, testcontainers.TerminateContainer(container)) })

	scripts := filepath.Join("..", "docker", "postgres")
	require.NoError(t, container.CopyFileToContainer(ctx, filepath.Join(scripts, "provision.sh"), provisionScriptPath, 0o755))
	require.NoError(t, container.CopyFileToContainer(ctx, filepath.Join(scripts, "restore-grants.sql"), "/tmp/restore-grants.sql", 0o644))

	for _, app := range []string{"source", "restored"} {
		code, output := provision(t, container, app, app+"_owner", app+"_api")
		require.Zero(t, code, output)
	}

	adminURL, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	urlFor := func(role, db string) string {
		u, err := url.Parse(adminURL)
		require.NoError(t, err)
		u.User = url.UserPassword(role, provisionPassword(role))
		u.Path = "/" + db
		return u.String()
	}
	ensurePartition := func(db string) {
		pool, err := pgxpool.New(ctx, urlFor(db+"_api", db))
		require.NoError(t, err)
		defer pool.Close()
		require.NoError(t, EnsureRuntimeRole(ctx, pool))
		_, err = pool.Exec(ctx, "SELECT app_ensure_audit_logs_partition(DATE '2030-01-01')")
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "SELECT 1 FROM users")
		require.NoError(t, err)
	}
	privileges := func(db string) []string {
		conn, err := pgx.Connect(ctx, urlFor(db+"_owner", db))
		require.NoError(t, err)
		defer func() { assert.NoError(t, conn.Close(ctx)) }()
		rows, err := conn.Query(ctx, privilegesQuery, db+"_owner")
		require.NoError(t, err)
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		return lines
	}

	require.NoError(t, runTestMigrations(urlFor("source_owner", "source")))
	ensurePartition("source")

	execInContainer(t, container, nil,
		"pg_dump", "-U", testDBUser, "-Fc", "--no-acl", "--no-owner", "-f", "/tmp/source.dump", "source")
	execInContainer(t, container, nil,
		"pg_restore", "-U", testDBUser, "--exit-on-error", "--no-owner", "--no-acl",
		"--role=restored_owner", "-d", "restored", "/tmp/source.dump")
	execInContainer(t, container, []string{"PGPASSWORD=" + provisionPassword("restored_owner")},
		"psql", "-h", "127.0.0.1", "-U", "restored_owner", "-d", "restored",
		"-v", "ON_ERROR_STOP=1", "-f", "/tmp/restore-grants.sql")

	t.Run("success - owners and privileges match a migrated database", func(t *testing.T) {
		assert.Equal(t, privileges("source"), privileges("restored"))
	})

	t.Run("success - the api role works on the restored database", func(t *testing.T) {
		ensurePartition("restored")
	})
}
