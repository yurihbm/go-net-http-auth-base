package repositories

import (
	"context"
	"errors"
	"strings"
	"time"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/postgres"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

type UsersPostgresRepository struct {
	q *postgres.Queries
}

var _ domain.UsersRepository = (*UsersPostgresRepository)(nil)

func NewUsersPostgresRepository(db postgres.DBTX) domain.UsersRepository {
	return &UsersPostgresRepository{
		q: postgres.New(db),
	}
}

func (r *UsersPostgresRepository) FindByUUID(ctx context.Context, uuidStr string) (*domain.User, error) {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return nil, err
	}

	user, err := r.q.GetUserByUUID(ctx, *uuid)
	if err != nil {
		if noRowsErr := isNoRowsError(err, "users.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	domainUser := toDomainUser(user)
	return &domainUser, nil
}

func (r *UsersPostgresRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	user, err := r.q.GetUserByEmail(ctx, email)
	if err != nil {
		if noRowsErr := isNoRowsError(err, "users.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	domainUser := toDomainUser(user)
	return &domainUser, nil
}

func (r *UsersPostgresRepository) Create(ctx context.Context, user domain.User) (*domain.User, error) {
	params := postgres.CreateUserParams{
		Name:         user.Name,
		Email:        user.Email,
		PasswordHash: pgtype.Text{String: user.PasswordHash, Valid: true},
	}

	createdUser, err := r.q.CreateUser(ctx, params)
	if err != nil {
		if conflictErr := isConflictError(err, "users.email.conflict"); conflictErr != nil {
			return nil, conflictErr
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	// Update the user object with the data from the database
	user = toDomainUser(createdUser)
	return &user, nil
}

func (r *UsersPostgresRepository) Update(ctx context.Context, user domain.User) (*domain.User, error) {
	uuid, err := parseUsersUUID(user.UUID)
	if err != nil {
		return nil, err
	}

	params := postgres.UpdateUserParams{
		Uuid: *uuid,
		Name: user.Name,
	}

	if user.PasswordHash != "" {
		params.PasswordHash = pgtype.Text{String: user.PasswordHash, Valid: true}
	}

	updatedUser, err := r.q.UpdateUser(ctx, params)
	if err != nil {
		if noRowsErr := isNoRowsError(err, "users.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	user = toDomainUser(updatedUser)
	return &user, nil
}

func (r *UsersPostgresRepository) UpdateEmail(ctx context.Context, uuidStr string, email string, expectedVersion int, changedAt *time.Time) (*domain.User, error) {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return nil, err
	}

	updatedUser, err := r.q.UpdateUserEmail(ctx, postgres.UpdateUserEmailParams{
		Uuid:            *uuid,
		Email:           email,
		ChangedAt:       toTimestamptz(changedAt),
		ExpectedVersion: int32(expectedVersion),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.NewUnauthorizedError("users.emailChange.staleToken")
		}
		if conflictErr := isConflictError(err, "users.email.conflict"); conflictErr != nil {
			return nil, conflictErr
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	user := toDomainUser(updatedUser)
	return &user, nil
}

func (r *UsersPostgresRepository) UpdateRole(ctx context.Context, uuidStr string, role domain.UserRole) (*domain.User, error) {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return nil, err
	}

	updatedUser, err := r.q.UpdateUserRole(ctx, postgres.UpdateUserRoleParams{
		Uuid: *uuid,
		Role: postgres.UserRole(role),
	})
	if err != nil {
		if noRowsErr := isNoRowsError(err, "users.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	user := toDomainUser(updatedUser)
	return &user, nil
}

func (r *UsersPostgresRepository) UpdatePassword(ctx context.Context, uuidStr string, passwordHash string, expectedEmailVersion *int) (*domain.User, error) {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return nil, err
	}

	params := postgres.UpdateUserPasswordParams{
		Uuid:         *uuid,
		PasswordHash: pgtype.Text{String: passwordHash, Valid: true},
	}
	if expectedEmailVersion != nil {
		params.ExpectedEmailVersion = pgtype.Int4{Int32: int32(*expectedEmailVersion), Valid: true}
	}

	updatedUser, err := r.q.UpdateUserPassword(ctx, params)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if expectedEmailVersion != nil {
				return nil, domain.ErrPasswordResetInvalidCode
			}
			return nil, domain.NewNotFoundError("users.notFound")
		}
		return nil, domain.NewInternalServerError("users.internalServerError", err)
	}

	user := toDomainUser(updatedUser)
	return &user, nil
}

func (r *UsersPostgresRepository) ReserveStepUpGuess(ctx context.Context, uuidStr string, window time.Duration) error {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return err
	}

	_, err = r.q.ReserveUserStepUpGuess(ctx, postgres.ReserveUserStepUpGuessParams{
		Uuid:          *uuid,
		FailureWindow: postgres.ToInterval(window),
		MaxFailures:   int32(domain.StepUpMaxUserFailures),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.ErrStepUpUserLocked
		}
		return domain.NewInternalServerError("users.internalServerError", err)
	}
	return nil
}

func (r *UsersPostgresRepository) RefundStepUpGuess(ctx context.Context, uuidStr string) error {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return err
	}

	if err := r.q.RefundUserStepUpGuess(ctx, *uuid); err != nil {
		return domain.NewInternalServerError("users.internalServerError", err)
	}
	return nil
}

func (r *UsersPostgresRepository) LockByUUID(ctx context.Context, uuidStr string) error {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return err
	}

	if err := r.q.LockUserByUUID(ctx, *uuid); err != nil {
		return domain.NewInternalServerError("users.internalServerError", err)
	}
	return nil
}

func (r *UsersPostgresRepository) Delete(ctx context.Context, uuidStr string) error {
	uuid, err := parseUsersUUID(uuidStr)
	if err != nil {
		return err
	}

	err = r.q.DeleteUser(ctx, *uuid)
	if err != nil {
		return domain.NewInternalServerError("users.internalServerError", err)
	}
	return nil
}

func (r *UsersPostgresRepository) List(ctx context.Context, dto domain.ListUsersDTO) ([]domain.User, int64, error) {
	var role postgres.NullUserRole
	if dto.Role != nil {
		role = postgres.NullUserRole{UserRole: postgres.UserRole(*dto.Role), Valid: true}
	}

	var search pgtype.Text
	if dto.Search != nil {
		search = pgtype.Text{String: likeEscaper.Replace(*dto.Search), Valid: true}
	}

	var cursor pgtype.UUID
	if dto.Cursor != nil {
		parsed, err := parseUsersCursorUUID(*dto.Cursor)
		if err != nil {
			return nil, 0, err
		}
		cursor = *parsed
	}

	total, err := r.q.CountUsers(ctx, postgres.CountUsersParams{Role: role, Search: search})
	if err != nil {
		return nil, 0, domain.NewInternalServerError("users.internalServerError", err)
	}

	rows, err := r.q.ListUsers(ctx, postgres.ListUsersParams{
		Role:     role,
		Search:   search,
		Cursor:   cursor,
		PageSize: int64(dto.Limit),
	})
	if err != nil {
		return nil, 0, domain.NewInternalServerError("users.internalServerError", err)
	}

	users := make([]domain.User, 0, len(rows))
	for _, row := range rows {
		users = append(users, toDomainUser(row))
	}

	return users, total, nil
}

func toDomainUser(user postgres.User) domain.User {
	var uuidBytes = user.Uuid.Bytes
	return domain.User{
		UUID:                      uuid.UUID(uuidBytes).String(),
		Name:                      user.Name,
		Email:                     user.Email,
		Role:                      domain.UserRole(user.Role),
		EmailVersion:              int(user.EmailVersion),
		EmailChangedAt:            unixOrZero(user.EmailChangedAt),
		StepUpFailures:            int(user.StepUpFailures),
		StepUpFailuresWindowStart: unixOrZero(user.StepUpFailuresWindowStart),
		PasswordHash:              user.PasswordHash.String,
		CreatedAt:                 user.CreatedAt.Time.Unix(),
		UpdatedAt:                 user.UpdatedAt.Time.Unix(),
	}
}

func parseUsersUUID(uuidStr string) (*pgtype.UUID, error) {
	return parseUUID(uuidStr, "users.invalidUserUUID")
}

func parseUsersCursorUUID(uuidStr string) (*pgtype.UUID, error) {
	return parseUUID(uuidStr, "users.invalidCursor")
}

func (r *UsersPostgresRepository) IsEmailReserved(ctx context.Context, email string) (bool, error) {
	reserved, err := r.q.IsEmailReserved(ctx, postgres.IsEmailReservedParams{
		Email:       email,
		LockSeconds: domain.EmailChangeLock.Seconds(),
	})
	if err != nil {
		return false, domain.NewInternalServerError("users.internalServerError", err)
	}
	return reserved, nil
}
