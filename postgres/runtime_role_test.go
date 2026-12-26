package postgres_test

import (
	"context"
	"net/url"
	"os"
	"testing"

	"go-net-http-auth-base/postgres"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnsureRuntimeRole(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	pools, cleanup, err := postgres.NewTestPool(ctx)
	require.NoError(t, err)
	defer cleanup()

	connectAs := func(t *testing.T, user, password string) *pgxpool.Pool {
		t.Helper()
		dbURL, err := url.Parse(os.Getenv("DATABASE_URL"))
		require.NoError(t, err)
		dbURL.User = url.UserPassword(user, password)
		pool, err := pgxpool.New(ctx, dbURL.String())
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		return pool
	}

	t.Run("success - a member of app_runtime", func(t *testing.T) {
		assert.NoError(t, postgres.EnsureRuntimeRole(ctx, pools.App))
	})

	t.Run("error - a superuser", func(t *testing.T) {
		err := postgres.EnsureRuntimeRole(ctx, pools.Owner)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "superuser")
	})

	t.Run("error - a role with BYPASSRLS", func(t *testing.T) {
		_, err := pools.Owner.Exec(ctx, "CREATE ROLE bypasser LOGIN PASSWORD 'bypasser' BYPASSRLS IN ROLE app_runtime")
		require.NoError(t, err)

		err = postgres.EnsureRuntimeRole(ctx, connectAs(t, "bypasser", "bypasser"))

		require.Error(t, err)
		assert.Contains(t, err.Error(), "BYPASSRLS")
	})

	t.Run("error - the owner of the tables", func(t *testing.T) {
		_, err := pools.Owner.Exec(ctx, "CREATE ROLE tableowner LOGIN PASSWORD 'tableowner' IN ROLE app_runtime")
		require.NoError(t, err)
		_, err = pools.Owner.Exec(ctx, "ALTER TABLE organizations OWNER TO tableowner")
		require.NoError(t, err)
		defer func() {
			_, err := pools.Owner.Exec(ctx, "ALTER TABLE organizations OWNER TO CURRENT_USER")
			require.NoError(t, err)
		}()

		err = postgres.EnsureRuntimeRole(ctx, connectAs(t, "tableowner", "tableowner"))

		require.Error(t, err)
		assert.Contains(t, err.Error(), "owns")
	})

	t.Run("error - canceled context", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()

		assert.Error(t, postgres.EnsureRuntimeRole(canceled, pools.App))
	})
}
