package repositories_test

import (
	"context"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/repositories"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const currentUserQuery = "SELECT coalesce(current_setting('app.user_uuid', true), '')"

func setupScopedDBTest(t *testing.T) (*repositories.ScopedDB, *repositories.PostgresTransactor) {
	if testing.Short() {
		t.Skip("Skipping repository tests in short mode.")
	}
	return repositories.NewScopedDB(testDB), repositories.NewPostgresTransactor(testDB)
}

func scopedCurrentUser(t *testing.T, ctx context.Context, db *repositories.ScopedDB) string {
	t.Helper()
	var current string
	require.NoError(t, db.QueryRow(ctx, currentUserQuery).Scan(&current))
	return current
}

func TestNewScopedDB(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		assert.NotNil(t, repositories.NewScopedDB(nil))
	})
}

func TestScopedDB_QueryRow(t *testing.T) {
	db, transactor := setupScopedDBTest(t)

	t.Run("success - outside a transaction the statement sees the actor", func(t *testing.T) {
		actorUUID := uuid.NewString()
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: actorUUID})

		assert.Equal(t, actorUUID, scopedCurrentUser(t, ctx, db))
	})

	t.Run("success - without an actor the user is empty", func(t *testing.T) {
		assert.Empty(t, scopedCurrentUser(t, context.Background(), db))
	})

	t.Run("success - the actor does not leak to the next use of the connection", func(t *testing.T) {
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: uuid.NewString()})
		scopedCurrentUser(t, ctx, db)

		for range int(testDB.Stat().MaxConns()) {
			var current string
			require.NoError(t, testDB.QueryRow(context.Background(), currentUserQuery).Scan(&current))
			assert.Empty(t, current)
		}
	})

	t.Run("success - inside a transaction an actor change applies to the next statement", func(t *testing.T) {
		first, second := uuid.NewString(), uuid.NewString()
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: first})

		err := transactor.WithinTx(ctx, func(ctx context.Context) error {
			assert.Equal(t, first, scopedCurrentUser(t, ctx, db))
			ctx = domain.ContextWithActor(ctx, domain.Actor{UUID: second})
			assert.Equal(t, second, scopedCurrentUser(t, ctx, db))
			return nil
		})

		require.NoError(t, err)
	})

	t.Run("error - a failed statement is returned by Scan", func(t *testing.T) {
		var value int
		err := db.QueryRow(context.Background(), "SELECT 1/0").Scan(&value)

		assert.Error(t, err)
	})

	t.Run("error - canceled context", func(t *testing.T) {
		var current string
		err := db.QueryRow(canceledContext(), currentUserQuery).Scan(&current)

		assert.Error(t, err)
	})
}

func TestScopedDB_Query(t *testing.T) {
	db, transactor := setupScopedDBTest(t)

	t.Run("success - outside a transaction every row sees the actor", func(t *testing.T) {
		actorUUID := uuid.NewString()
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: actorUUID})

		rows, err := db.Query(ctx, "SELECT current_setting('app.user_uuid', true) FROM generate_series(1, 3)")
		require.NoError(t, err)
		var got []string
		for rows.Next() {
			var current string
			require.NoError(t, rows.Scan(&current))
			got = append(got, current)
		}
		rows.Close()

		require.NoError(t, rows.Err())
		assert.Equal(t, []string{actorUUID, actorUUID, actorUUID}, got)
	})

	t.Run("success - inside a transaction", func(t *testing.T) {
		actorUUID := uuid.NewString()
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: actorUUID})

		err := transactor.WithinTx(ctx, func(ctx context.Context) error {
			rows, err := db.Query(ctx, currentUserQuery)
			require.NoError(t, err)
			defer rows.Close()
			require.True(t, rows.Next())
			var current string
			require.NoError(t, rows.Scan(&current))
			assert.Equal(t, actorUUID, current)
			return nil
		})

		require.NoError(t, err)
	})

	t.Run("error - invalid statement", func(t *testing.T) {
		rows, err := db.Query(context.Background(), "SELECT FROM missing_table")

		assert.Error(t, err)
		assert.Nil(t, rows)
	})

	t.Run("error - canceled context", func(t *testing.T) {
		rows, err := db.Query(canceledContext(), currentUserQuery)

		assert.Error(t, err)
		assert.Nil(t, rows)
	})
}

func TestScopedDB_Exec(t *testing.T) {
	db, transactor := setupScopedDBTest(t)

	t.Run("success - outside a transaction", func(t *testing.T) {
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: uuid.NewString()})

		tag, err := db.Exec(ctx, "SELECT current_setting('app.user_uuid', true)")

		require.NoError(t, err)
		assert.Equal(t, int64(1), tag.RowsAffected())
	})

	t.Run("success - inside a transaction", func(t *testing.T) {
		err := transactor.WithinTx(context.Background(), func(ctx context.Context) error {
			_, err := db.Exec(ctx, "SELECT 1")
			return err
		})

		require.NoError(t, err)
	})

	t.Run("error - a failed statement", func(t *testing.T) {
		_, err := db.Exec(context.Background(), "SELECT 1/0")

		assert.Error(t, err)
	})

	t.Run("error - canceled context", func(t *testing.T) {
		_, err := db.Exec(canceledContext(), "SELECT 1")

		assert.Error(t, err)
	})
}
