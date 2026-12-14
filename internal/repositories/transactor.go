package repositories

import (
	"context"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/postgres"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type txContextKey struct{}

// txState is the active transaction of a context. actorUUID is the app.user_uuid
// that ScopedDB last applied to it, so a nested call only sets it again when the
// actor changes.
type txState struct {
	tx           pgx.Tx
	actorUUID    string
	actorApplied bool
}

func txFromContext(ctx context.Context) (*txState, bool) {
	state, ok := ctx.Value(txContextKey{}).(*txState)
	return state, ok
}

type PostgresTransactor struct {
	pool *pgxpool.Pool
}

var _ domain.Transactor = (*PostgresTransactor)(nil)

func NewPostgresTransactor(pool *pgxpool.Pool) *PostgresTransactor {
	return &PostgresTransactor{pool: pool}
}

func (t *PostgresTransactor) WithinTx(ctx context.Context, fn func(ctx context.Context) error) (err error) {
	if _, ok := txFromContext(ctx); ok {
		return fn(ctx)
	}

	tx, err := t.pool.Begin(ctx)
	if err != nil {
		return err
	}

	rollback := func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}

	defer func() {
		if r := recover(); r != nil {
			rollback()
			panic(r)
		}
	}()

	if err := fn(context.WithValue(ctx, txContextKey{}, &txState{tx: tx})); err != nil {
		rollback()
		return err
	}

	return tx.Commit(ctx)
}

type TxAwareDB struct {
	pool *pgxpool.Pool
}

var _ postgres.DBTX = (*TxAwareDB)(nil)

func NewTxAwareDB(pool *pgxpool.Pool) *TxAwareDB {
	return &TxAwareDB{pool: pool}
}

func (d *TxAwareDB) executor(ctx context.Context) postgres.DBTX {
	if state, ok := txFromContext(ctx); ok {
		return state.tx
	}
	return d.pool
}

func (d *TxAwareDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return d.executor(ctx).Exec(ctx, sql, args...)
}

func (d *TxAwareDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return d.executor(ctx).Query(ctx, sql, args...)
}

func (d *TxAwareDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return d.executor(ctx).QueryRow(ctx, sql, args...)
}
