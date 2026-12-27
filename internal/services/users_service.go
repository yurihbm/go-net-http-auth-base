package services

import (
	"context"
	"time"

	"go-net-http-auth-base/internal/domain"
)

var errForbiddenUserAccess = domain.NewForbiddenError("users.forbidden")

type usersService struct {
	usersRepository         domain.UsersRepository
	organizationsRepository domain.OrganizationsRepository
	transactor              domain.Transactor
	now                     func() time.Time
}

func NewUserService(usersRepository domain.UsersRepository, organizationsRepository domain.OrganizationsRepository, transactor domain.Transactor, now func() time.Time) domain.UsersService {
	return &usersService{usersRepository: usersRepository, organizationsRepository: organizationsRepository, transactor: transactor, now: now}
}

func (s *usersService) GetByUUID(ctx context.Context, actor domain.Actor, uuid string) (*domain.User, error) {
	if !actor.CanAccess(uuid) {
		return nil, errForbiddenUserAccess
	}
	return s.usersRepository.FindByUUID(ctx, uuid)
}

func (s *usersService) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	return s.usersRepository.FindByEmail(ctx, normalizeEmail(email))
}

func (s *usersService) PromoteToAdmin(ctx context.Context, email string) (*domain.User, bool, error) {
	user, err := s.usersRepository.FindByEmail(ctx, normalizeEmail(email))
	if err != nil {
		return nil, false, err
	}
	if user.Role == domain.RoleAdmin {
		return user, false, nil
	}

	promoted, err := s.usersRepository.UpdateRole(ctx, user.UUID, domain.RoleAdmin)
	if err != nil {
		return nil, false, err
	}
	return promoted, true, nil
}

func (s *usersService) Create(ctx context.Context, dto domain.NewUserDTO) (*domain.User, error) {
	user := domain.User{
		Name:         dto.Name,
		Email:        normalizeEmail(dto.Email),
		PasswordHash: dto.PasswordHash,
		Role:         domain.RoleUser,
	}
	return s.createUnreserved(ctx, user)
}

func (s *usersService) CreateOAuth(ctx context.Context, dto domain.CreateOAuthUserDTO) (*domain.User, error) {
	email := normalizeEmail(dto.Email)
	user := domain.User{
		Name:  normalizeDisplayName(dto.Name, email),
		Email: email,
		Role:  domain.RoleUser,
	}
	return s.createUnreserved(ctx, user)
}

func (s *usersService) Update(ctx context.Context, actor domain.Actor, uuid string, dto domain.UserUpdateDTO) (*domain.User, error) {
	if !actor.CanAccess(uuid) {
		return nil, errForbiddenUserAccess
	}

	user, err := s.usersRepository.FindByUUID(ctx, uuid)
	if err != nil {
		return nil, err
	}

	if dto.Name != nil {
		user.Name = *dto.Name
	}

	return s.usersRepository.Update(ctx, *user)
}

// The reservation is checked after the write, inside its transaction: a write
// that waited on a concurrent email change only proceeds once that change is
// committed, so the check sees the reservation it created.
func (s *usersService) createUnreserved(ctx context.Context, user domain.User) (*domain.User, error) {
	var created *domain.User
	err := s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		var err error
		created, err = s.usersRepository.Create(ctx, user)
		if err != nil {
			return err
		}
		if err := ensureEmailNotReserved(ctx, s.usersRepository, user.Email); err != nil {
			return err
		}
		return s.createPersonalOrganization(ctx, *created)
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// The new user becomes the actor of the rest of the transaction: the database
// only lets the current user own the organization it creates (ADR-019).
func (s *usersService) createPersonalOrganization(ctx context.Context, user domain.User) error {
	ctx = domain.ContextWithActor(ctx, domain.Actor{UUID: user.UUID, Role: user.Role})
	_, err := s.organizationsRepository.CreateWithOwner(ctx, domain.Organization{
		Name:              user.Name,
		PersonalOwnerUUID: user.UUID,
	}, user.UUID)
	return err
}

// A recently changed email stays reserved for its previous owner during the
// lock window so the undo link can still restore it.
func ensureEmailNotReserved(ctx context.Context, usersRepository domain.UsersRepository, email string) error {
	reserved, err := usersRepository.IsEmailReserved(ctx, email)
	if err != nil {
		return err
	}
	if reserved {
		return domain.NewConflictError("users.email.conflict")
	}
	return nil
}

func isEmailChangeLocked(user *domain.User, now time.Time) bool {
	return user.EmailChangedAt != 0 && now.Before(time.Unix(user.EmailChangedAt, 0).Add(domain.EmailChangeLock))
}

func (s *usersService) Delete(ctx context.Context, actor domain.Actor, uuid string) error {
	if !actor.CanAccess(uuid) {
		return errForbiddenUserAccess
	}

	if actor.UUID == uuid {
		user, err := s.usersRepository.FindByUUID(ctx, uuid)
		if err != nil {
			return err
		}
		if isEmailChangeLocked(user, s.now()) {
			return domain.NewConflictError("users.emailChange.locked")
		}
	}

	return s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		// The user lock comes first: a new membership references the user row, so
		// none can appear while the account is being deleted.
		if err := s.usersRepository.LockByUUID(ctx, uuid); err != nil {
			return err
		}
		// Member changes lock the organization too, so between the check and the
		// deletion no other owner can leave and the user cannot be promoted.
		if err := s.organizationsRepository.LockSharedByMember(ctx, uuid); err != nil {
			return err
		}
		soleOwner, err := s.organizationsRepository.IsSoleOwnerWithMembers(ctx, uuid)
		if err != nil {
			return err
		}
		if soleOwner {
			return domain.NewConflictError("users.delete.soleOrganizationOwner")
		}
		if err := s.organizationsRepository.DeleteSharedWithOnlyMember(ctx, uuid); err != nil {
			return err
		}
		return s.usersRepository.Delete(ctx, uuid)
	})
}

func (s *usersService) List(ctx context.Context, dto domain.ListUsersDTO) (*domain.Page[domain.User], error) {
	limit := dto.Limit
	dto.Limit++
	users, total, err := s.usersRepository.List(ctx, dto)
	if err != nil {
		return nil, err
	}

	return domain.NewPage(users, total, limit, func(u domain.User) string { return u.UUID }), nil
}
