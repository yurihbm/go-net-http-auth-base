package repositories

import (
	"errors"
	"go-net-http-auth-base/internal/domain"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func parseUUID(uuidStr string, errorMessage string) (*pgtype.UUID, error) {
	parsedUUID, err := uuid.Parse(uuidStr)
	if err != nil {
		return nil, domain.NewValidationError(
			errorMessage,
			map[string]string{"uuid": err.Error()},
		)
	}

	return &pgtype.UUID{Bytes: [16]byte(parsedUUID), Valid: true}, nil
}

func isNoRowsError(err error, notFoundMessage string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.NewNotFoundError(notFoundMessage)
	}
	return nil
}

func isConflictError(err error, conflictMessage string) error {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		if pgErr.Code == "23505" {
			return domain.NewConflictError(conflictMessage)
		}
	}

	return nil
}

func isForeignKeyViolationError(err error, message string) error {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		if pgErr.Code == "23503" {
			return domain.NewNotFoundError(message)
		}
	}
	return nil
}

// Row-level security rejects a write with insufficient_privilege (42501).
func isInsufficientPrivilegeError(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == "42501"
}

// A SECURITY DEFINER function reports a missing row with no_data_found (P0002).
func isNoDataFoundError(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == "P0002"
}

func toTimestamptz(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: *t, Valid: true}
}

func unixOrZero(t pgtype.Timestamptz) int64 {
	if !t.Valid {
		return 0
	}
	return t.Time.Unix()
}
