package integration_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/repositories"
	"go-net-http-auth-base/internal/services"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUsersService_Create(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode.")
	}
	ctx := context.Background()
	db := repositories.NewTxAwareDB(testDB)
	usersRepo := repositories.NewUsersPostgresRepository(db)
	organizationsRepo := repositories.NewOrganizationsPostgresRepository(db)
	transactor := repositories.NewPostgresTransactor(testDB)
	dto := domain.NewUserDTO{Name: "New User", Email: "new@example.com", PasswordHash: "hash"}

	t.Run("success - creates the personal organization with the user as owner", func(t *testing.T) {
		truncateTables(ctx, testDB)
		service := services.NewUserService(usersRepo, organizationsRepo, transactor, time.Now)

		user, err := service.Create(ctx, dto)

		require.NoError(t, err)
		personal, err := organizationsRepo.FindPersonalByOwner(ctx, user.UUID)
		require.NoError(t, err)
		assert.Equal(t, "New User", personal.Name)
		member, err := organizationsRepo.FindMember(ctx, personal.UUID, user.UUID)
		require.NoError(t, err)
		assert.Equal(t, domain.OrganizationRoleOwner, member.Role)
	})

	t.Run("error - a failed owner membership rolls back the user and the organization", func(t *testing.T) {
		truncateTables(ctx, testDB)
		memberErr := errors.New("member insert failed")
		failing := failingAddMemberOrganizationsRepository{OrganizationsRepository: organizationsRepo, err: memberErr}
		service := services.NewUserService(usersRepo, failing, transactor, time.Now)

		user, err := service.Create(ctx, dto)

		assert.ErrorIs(t, err, memberErr)
		assert.Nil(t, user)
		assert.Zero(t, countRows(t, "users"))
		assert.Zero(t, countRows(t, "organizations"))
	})
}

func TestUsersService_Delete(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode.")
	}
	ctx := context.Background()
	db := repositories.NewTxAwareDB(testDB)
	usersRepo := repositories.NewUsersPostgresRepository(db)
	organizationsRepo := repositories.NewOrganizationsPostgresRepository(db)
	transactor := repositories.NewPostgresTransactor(testDB)
	service := services.NewUserService(usersRepo, organizationsRepo, transactor, time.Now)
	admin := domain.Actor{UUID: "admin-uuid", Role: domain.RoleAdmin}

	seedSharedOrganization := func(t *testing.T, members map[string]domain.OrganizationRole) *domain.Organization {
		t.Helper()
		organization, err := organizationsRepo.Create(ctx, domain.Organization{Name: "Acme"})
		require.NoError(t, err)
		for userUUID, role := range members {
			_, err := organizationsRepo.AddMember(ctx, domain.OrganizationMember{OrganizationUUID: organization.UUID, UserUUID: userUUID, Role: role})
			require.NoError(t, err)
		}
		return organization
	}

	t.Run("success - deletes the personal organization and the shared ones where the user is alone", func(t *testing.T) {
		truncateTables(ctx, testDB)
		user, err := service.Create(ctx, domain.NewUserDTO{Name: "User", Email: "user@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		other, err := service.Create(ctx, domain.NewUserDTO{Name: "Other", Email: "other@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		seedSharedOrganization(t, map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner})
		kept := seedSharedOrganization(t, map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleEditor, other.UUID: domain.OrganizationRoleOwner})

		require.NoError(t, service.Delete(ctx, admin, user.UUID))

		assert.Equal(t, 2, countRows(t, "organizations"))
		_, err = organizationsRepo.FindPersonalByOwner(ctx, other.UUID)
		assert.NoError(t, err)
		_, err = organizationsRepo.FindMember(ctx, kept.UUID, other.UUID)
		assert.NoError(t, err)
	})

	t.Run("error - a failed user deletion keeps every organization", func(t *testing.T) {
		truncateTables(ctx, testDB)
		user, err := service.Create(ctx, domain.NewUserDTO{Name: "User", Email: "user@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		seedSharedOrganization(t, map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner})
		deleteErr := errors.New("user delete failed")
		failing := services.NewUserService(failingDeleteUsersRepository{UsersRepository: usersRepo, err: deleteErr}, organizationsRepo, transactor, time.Now)

		err = failing.Delete(ctx, admin, user.UUID)

		assert.ErrorIs(t, err, deleteErr)
		assert.Equal(t, 1, countRows(t, "users"))
		assert.Equal(t, 2, countRows(t, "organizations"))
	})
}
