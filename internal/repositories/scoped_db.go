package repositories

import (
	"context"
	"log/slog"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/postgres"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const setCurrentUserQuery = "SELECT set_config('app.user_uuid', $1, true)"

// ScopedDB is the postgres.DBTX of repositories on tables with row-level
// security (ADR-019). Before a statement it sets app.user_uuid, local to the
// transaction, to the actor of the context (empty without one, so the policies
// hide every row). Inside a WithinTx it joins the transaction; outside one it
// runs the statement in a short transaction of its own, because the setting
// only lives as long as the transaction and must not leak to the next user of
// the pooled connection.
type ScopedDB struct {
	pool *pgxpool.Pool
}

var _ postgres.DBTX = (*ScopedDB)(nil)

func NewScopedDB(pool *pgxpool.Pool) *ScopedDB {
	return &ScopedDB{pool: pool}
}

func (d *ScopedDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if state, ok := txFromContext(ctx); ok {
		if err := state.applyActor(ctx); err != nil {
			return pgconn.CommandTag{}, err
		}
		return state.tx.Exec(ctx, sql, args...)
	}

	tx, err := d.begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	tag, err := tx.Exec(ctx, sql, args...)
	return tag, finish(ctx, tx, err)
}

func (d *ScopedDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if state, ok := txFromContext(ctx); ok {
		if err := state.applyActor(ctx); err != nil {
			return nil, err
		}
		return state.tx.Query(ctx, sql, args...)
	}

	tx, err := d.begin(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, finish(ctx, tx, err)
	}
	return &scopedRows{Rows: rows, ctx: ctx, tx: tx}, nil
}

func (d *ScopedDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if state, ok := txFromContext(ctx); ok {
		if err := state.applyActor(ctx); err != nil {
			return errRow{err: err}
		}
		return state.tx.QueryRow(ctx, sql, args...)
	}

	tx, err := d.begin(ctx)
	if err != nil {
		return errRow{err: err}
	}
	return scopedRow{row: tx.QueryRow(ctx, sql, args...), ctx: ctx, tx: tx}
}

func (d *ScopedDB) begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, setCurrentUserQuery, actorUUID(ctx)); err != nil {
		rollback(ctx, tx)
		return nil, err
	}
	return tx, nil
}

func (s *txState) applyActor(ctx context.Context) error {
	uuid := actorUUID(ctx)
	if s.actorApplied && s.actorUUID == uuid {
		return nil
	}
	if _, err := s.tx.Exec(ctx, setCurrentUserQuery, uuid); err != nil {
		return err
	}
	s.actorUUID, s.actorApplied = uuid, true
	return nil
}

func actorUUID(ctx context.Context) string {
	actor, _ := domain.ActorFromContext(ctx)
	return actor.UUID
}

func finish(ctx context.Context, tx pgx.Tx, err error) error {
	if err != nil {
		rollback(ctx, tx)
		return err
	}
	return tx.Commit(context.WithoutCancel(ctx))
}

func rollback(ctx context.Context, tx pgx.Tx) {
	_ = tx.Rollback(context.WithoutCancel(ctx))
}

type scopedRow struct {
	row pgx.Row
	ctx context.Context
	tx  pgx.Tx
}

func (r scopedRow) Scan(dest ...any) error {
	return finish(r.ctx, r.tx, r.row.Scan(dest...))
}

type errRow struct {
	err error
}

func (r errRow) Scan(...any) error {
	return r.err
}

// scopedRows ends its transaction when the rows are closed, which sqlc always
// does (defer rows.Close()). A commit failure there cannot be returned, so it
// is logged.
type scopedRows struct {
	pgx.Rows
	ctx    context.Context
	tx     pgx.Tx
	closed bool
}

func (r *scopedRows) Close() {
	r.Rows.Close()
	if r.closed {
		return
	}
	r.closed = true
	if err := finish(r.ctx, r.tx, r.Err()); err != nil && r.Err() == nil {
		slog.ErrorContext(r.ctx, "scoped query commit failed", "error", err)
	}
}
