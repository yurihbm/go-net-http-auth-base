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

type usersServiceFixture struct {
	users         domain.UsersRepository
	organizations domain.OrganizationsRepository
	transactor    domain.Transactor
}

func newUsersServiceFixture() usersServiceFixture {
	return usersServiceFixture{
		users:         repositories.NewUsersPostgresRepository(repositories.NewTxAwareDB(testDB)),
		organizations: repositories.NewOrganizationsPostgresRepository(repositories.NewScopedDB(testDB)),
		transactor:    repositories.NewPostgresTransactor(testDB),
	}
}

func asActor(user *domain.User) context.Context {
	return domain.ContextWithActor(context.Background(), domain.Actor{UUID: user.UUID, Role: user.Role})
}

func TestUsersService_Create(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode.")
	}
	ctx := context.Background()
	f := newUsersServiceFixture()
	dto := domain.NewUserDTO{Name: "New User", Email: "new@example.com", PasswordHash: "hash"}

	t.Run("success - creates the personal organization with the user as owner", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		service := services.NewUserService(f.users, f.organizations, f.transactor, time.Now)

		user, err := service.Create(ctx, dto)

		require.NoError(t, err)
		personal, err := f.organizations.FindPersonalByOwner(asActor(user), user.UUID)
		require.NoError(t, err)
		assert.Equal(t, "New User", personal.Name)
		member, err := f.organizations.FindMember(asActor(user), personal.UUID, user.UUID)
		require.NoError(t, err)
		assert.Equal(t, domain.OrganizationRoleOwner, member.Role)
	})

	t.Run("error - a failed personal organization rolls back the user", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		createErr := errors.New("organization insert failed")
		failing := failingCreateOrganizationsRepository{OrganizationsRepository: f.organizations, err: createErr}
		service := services.NewUserService(f.users, failing, f.transactor, time.Now)

		user, err := service.Create(ctx, dto)

		assert.ErrorIs(t, err, createErr)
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
	f := newUsersServiceFixture()
	service := services.NewUserService(f.users, f.organizations, f.transactor, time.Now)

	seedUsers := func(t *testing.T) (user, other, admin *domain.User) {
		t.Helper()
		var err error
		user, err = service.Create(ctx, domain.NewUserDTO{Name: "User", Email: "user@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		other, err = service.Create(ctx, domain.NewUserDTO{Name: "Other", Email: "other@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		admin, err = service.Create(ctx, domain.NewUserDTO{Name: "Admin", Email: "admin@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		admin, err = f.users.UpdateRole(ctx, admin.UUID, domain.RoleAdmin)
		require.NoError(t, err)
		return user, other, admin
	}

	seedSharedOrganization := func(t *testing.T, owner *domain.User, members map[*domain.User]domain.OrganizationRole) *domain.Organization {
		t.Helper()
		organization, err := f.organizations.CreateWithOwner(asActor(owner), domain.Organization{Name: "Acme"}, owner.UUID)
		require.NoError(t, err)
		for member, role := range members {
			_, err := f.organizations.AddMember(asActor(owner), domain.OrganizationMember{OrganizationUUID: organization.UUID, UserUUID: member.UUID, Role: role})
			require.NoError(t, err)
		}
		return organization
	}

	t.Run("success - an admin deletes the personal organization and the shared ones where the user is alone", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, other, admin := seedUsers(t)
		seedSharedOrganization(t, user, nil)
		kept := seedSharedOrganization(t, other, map[*domain.User]domain.OrganizationRole{user: domain.OrganizationRoleEditor})

		require.NoError(t, service.Delete(asActor(admin), domain.Actor{UUID: admin.UUID, Role: admin.Role}, user.UUID))

		assert.Equal(t, 3, countRows(t, "organizations"))
		_, err := f.organizations.FindMember(asActor(other), kept.UUID, other.UUID)
		assert.NoError(t, err)
		_, err = f.organizations.FindMember(asActor(other), kept.UUID, user.UUID)
		assert.Error(t, err)
	})

	t.Run("success - a user deletes their own account", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, _, _ := seedUsers(t)
		seedSharedOrganization(t, user, nil)

		require.NoError(t, service.Delete(asActor(user), domain.Actor{UUID: user.UUID, Role: user.Role}, user.UUID))

		assert.Equal(t, 2, countRows(t, "organizations"))
	})

	t.Run("error - the sole owner of an organization with other members", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, other, _ := seedUsers(t)
		seedSharedOrganization(t, user, map[*domain.User]domain.OrganizationRole{other: domain.OrganizationRoleViewer})

		err := service.Delete(asActor(user), domain.Actor{UUID: user.UUID, Role: user.Role}, user.UUID)

		var conflictErr *domain.ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, 3, countRows(t, "users"))
	})

	t.Run("error - a failed user deletion keeps every organization", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, _, admin := seedUsers(t)
		seedSharedOrganization(t, user, nil)
		deleteErr := errors.New("user delete failed")
		failing := services.NewUserService(failingDeleteUsersRepository{UsersRepository: f.users, err: deleteErr}, f.organizations, f.transactor, time.Now)

		err := failing.Delete(asActor(admin), domain.Actor{UUID: admin.UUID, Role: admin.Role}, user.UUID)

		assert.ErrorIs(t, err, deleteErr)
		assert.Equal(t, 3, countRows(t, "users"))
		assert.Equal(t, 4, countRows(t, "organizations"))
	})
}
