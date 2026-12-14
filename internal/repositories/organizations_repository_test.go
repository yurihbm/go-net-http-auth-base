package repositories_test

import (
	"context"
	"errors"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/repositories"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type organizationsRepoFixture struct {
	repo  domain.OrganizationsRepository
	users domain.UsersRepository
}

func setupOrganizationsRepoTest(t *testing.T) organizationsRepoFixture {
	if testing.Short() {
		t.Skip("Skipping repository tests in short mode.")
	}

	truncateTables(context.Background(), testDB)

	return organizationsRepoFixture{
		repo:  repositories.NewOrganizationsPostgresRepository(testDB),
		users: repositories.NewUsersPostgresRepository(testDB),
	}
}

func (f organizationsRepoFixture) seedUser(t *testing.T, email string) *domain.User {
	t.Helper()

	user, err := f.users.Create(context.Background(), domain.User{
		Name:         "User " + email,
		Email:        email,
		PasswordHash: "hashed_password",
		Role:         domain.RoleUser,
	})
	require.NoError(t, err)
	return user
}

func (f organizationsRepoFixture) seedOrganization(t *testing.T, personalOwnerUUID string, members map[string]domain.OrganizationRole) *domain.Organization {
	t.Helper()

	organization, err := f.repo.Create(context.Background(), domain.Organization{Name: "Acme", PersonalOwnerUUID: personalOwnerUUID})
	require.NoError(t, err)
	for userUUID, role := range members {
		_, err := f.repo.AddMember(context.Background(), domain.OrganizationMember{
			OrganizationUUID: organization.UUID,
			UserUUID:         userUUID,
			Role:             role,
		})
		require.NoError(t, err)
	}
	return organization
}

func (f organizationsRepoFixture) organizationExists(t *testing.T, organizationUUID string) bool {
	t.Helper()

	var exists bool
	err := testDB.QueryRow(context.Background(), "SELECT EXISTS (SELECT 1 FROM organizations WHERE uuid = $1)", organizationUUID).Scan(&exists)
	require.NoError(t, err)
	return exists
}

func TestNewOrganizationsPostgresRepository(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		assert.NotNil(t, repositories.NewOrganizationsPostgresRepository(nil))
	})
}

func TestOrganizationsPostgresRepository_Create(t *testing.T) {
	f := setupOrganizationsRepoTest(t)
	ctx := context.Background()

	t.Run("success - shared organization", func(t *testing.T) {
		organization, err := f.repo.Create(ctx, domain.Organization{Name: "Acme"})

		require.NoError(t, err)
		assert.NotEmpty(t, organization.UUID)
		assert.Equal(t, "Acme", organization.Name)
		assert.False(t, organization.Personal)
		assert.Empty(t, organization.PersonalOwnerUUID)
		assert.NotZero(t, organization.CreatedAt)
		assert.NotZero(t, organization.UpdatedAt)
	})

	t.Run("success - personal organization", func(t *testing.T) {
		owner := f.seedUser(t, "personal@example.com")

		organization, err := f.repo.Create(ctx, domain.Organization{Name: "Personal", PersonalOwnerUUID: owner.UUID})

		require.NoError(t, err)
		assert.True(t, organization.Personal)
		assert.Equal(t, owner.UUID, organization.PersonalOwnerUUID)
	})

	t.Run("error - second personal organization for the same user", func(t *testing.T) {
		owner := f.seedUser(t, "twice@example.com")
		f.seedOrganization(t, owner.UUID, nil)

		organization, err := f.repo.Create(ctx, domain.Organization{Name: "Again", PersonalOwnerUUID: owner.UUID})

		var conflictErr *domain.ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, "organizations.personal.conflict", conflictErr.Error())
		assert.Nil(t, organization)
	})

	t.Run("error - personal owner does not exist", func(t *testing.T) {
		organization, err := f.repo.Create(ctx, domain.Organization{Name: "Ghost", PersonalOwnerUUID: uuid.NewString()})

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, organization)
	})

	t.Run("error - invalid personal owner uuid", func(t *testing.T) {
		organization, err := f.repo.Create(ctx, domain.Organization{Name: "Invalid", PersonalOwnerUUID: "not-a-uuid"})

		require.Error(t, err)
		assert.Nil(t, organization)
	})

	t.Run("error - canceled context", func(t *testing.T) {
		organization, err := f.repo.Create(canceledContext(), domain.Organization{Name: "Acme"})

		var internalErr *domain.InternalServerError
		require.ErrorAs(t, err, &internalErr)
		assert.Nil(t, organization)
	})
}

func TestOrganizationsPostgresRepository_FindPersonalByOwner(t *testing.T) {
	f := setupOrganizationsRepoTest(t)
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		owner := f.seedUser(t, "owner@example.com")
		personal := f.seedOrganization(t, owner.UUID, nil)

		organization, err := f.repo.FindPersonalByOwner(ctx, owner.UUID)

		require.NoError(t, err)
		assert.Equal(t, personal.UUID, organization.UUID)
		assert.True(t, organization.Personal)
	})

	t.Run("error - not found", func(t *testing.T) {
		user := f.seedUser(t, "no-personal@example.com")

		organization, err := f.repo.FindPersonalByOwner(ctx, user.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.notFound", notFoundErr.Error())
		assert.Nil(t, organization)
	})

	t.Run("error - not found after the owner is deleted", func(t *testing.T) {
		owner := f.seedUser(t, "deleted@example.com")
		f.seedOrganization(t, owner.UUID, map[string]domain.OrganizationRole{owner.UUID: domain.OrganizationRoleOwner})
		require.NoError(t, f.users.Delete(ctx, owner.UUID))

		organization, err := f.repo.FindPersonalByOwner(ctx, owner.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, organization)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		organization, err := f.repo.FindPersonalByOwner(ctx, "not-a-uuid")

		require.Error(t, err)
		assert.Nil(t, organization)
	})
}

func TestOrganizationsPostgresRepository_AddMember(t *testing.T) {
	f := setupOrganizationsRepoTest(t)
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		user := f.seedUser(t, "member@example.com")
		organization := f.seedOrganization(t, "", nil)

		member, err := f.repo.AddMember(ctx, domain.OrganizationMember{
			OrganizationUUID: organization.UUID,
			UserUUID:         user.UUID,
			Role:             domain.OrganizationRoleEditor,
		})

		require.NoError(t, err)
		assert.Equal(t, organization.UUID, member.OrganizationUUID)
		assert.Equal(t, user.UUID, member.UserUUID)
		assert.Equal(t, domain.OrganizationRoleEditor, member.Role)
		assert.NotZero(t, member.CreatedAt)
	})

	t.Run("error - already a member", func(t *testing.T) {
		user := f.seedUser(t, "duplicate@example.com")
		organization := f.seedOrganization(t, "", map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleViewer})

		member, err := f.repo.AddMember(ctx, domain.OrganizationMember{
			OrganizationUUID: organization.UUID,
			UserUUID:         user.UUID,
			Role:             domain.OrganizationRoleEditor,
		})

		var conflictErr *domain.ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, "organizations.members.conflict", conflictErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - organization does not exist", func(t *testing.T) {
		user := f.seedUser(t, "orphan@example.com")

		member, err := f.repo.AddMember(ctx, domain.OrganizationMember{
			OrganizationUUID: uuid.NewString(),
			UserUUID:         user.UUID,
			Role:             domain.OrganizationRoleViewer,
		})

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, member)
	})

	t.Run("error - invalid organization uuid", func(t *testing.T) {
		member, err := f.repo.AddMember(ctx, domain.OrganizationMember{OrganizationUUID: "not-a-uuid", UserUUID: uuid.NewString()})

		require.Error(t, err)
		assert.Nil(t, member)
	})
}

func TestOrganizationsPostgresRepository_FindMember(t *testing.T) {
	f := setupOrganizationsRepoTest(t)
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		user := f.seedUser(t, "found@example.com")
		organization := f.seedOrganization(t, "", map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner})

		member, err := f.repo.FindMember(ctx, organization.UUID, user.UUID)

		require.NoError(t, err)
		assert.Equal(t, domain.OrganizationRoleOwner, member.Role)
	})

	t.Run("error - not a member", func(t *testing.T) {
		user := f.seedUser(t, "outsider@example.com")
		organization := f.seedOrganization(t, "", nil)

		member, err := f.repo.FindMember(ctx, organization.UUID, user.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.members.notFound", notFoundErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - not found after the user is deleted", func(t *testing.T) {
		user := f.seedUser(t, "gone@example.com")
		other := f.seedUser(t, "stays@example.com")
		organization := f.seedOrganization(t, "", map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleEditor, other.UUID: domain.OrganizationRoleOwner})
		require.NoError(t, f.users.Delete(ctx, user.UUID))

		member, err := f.repo.FindMember(ctx, organization.UUID, user.UUID)

		var notFoundErr *domain.NotFoundError
		require.True(t, errors.As(err, &notFoundErr))
		assert.Nil(t, member)
		assert.True(t, f.organizationExists(t, organization.UUID))
	})

	t.Run("error - invalid user uuid", func(t *testing.T) {
		member, err := f.repo.FindMember(ctx, uuid.NewString(), "not-a-uuid")

		require.Error(t, err)
		assert.Nil(t, member)
	})
}

func TestOrganizationsPostgresRepository_IsSoleOwnerWithMembers(t *testing.T) {
	f := setupOrganizationsRepoTest(t)
	ctx := context.Background()

	cases := []struct {
		name    string
		members func(user, other *domain.User) map[string]domain.OrganizationRole
		want    bool
	}{
		{
			name: "sole owner with another member",
			members: func(user, other *domain.User) map[string]domain.OrganizationRole {
				return map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner, other.UUID: domain.OrganizationRoleViewer}
			},
			want: true,
		},
		{
			name: "one of two owners",
			members: func(user, other *domain.User) map[string]domain.OrganizationRole {
				return map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner, other.UUID: domain.OrganizationRoleOwner}
			},
			want: false,
		},
		{
			name: "only member",
			members: func(user, _ *domain.User) map[string]domain.OrganizationRole {
				return map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner}
			},
			want: false,
		},
		{
			name: "editor of an organization owned by someone else",
			members: func(user, other *domain.User) map[string]domain.OrganizationRole {
				return map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleEditor, other.UUID: domain.OrganizationRoleOwner}
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			truncateTables(ctx, testDB)
			user := f.seedUser(t, "user@example.com")
			other := f.seedUser(t, "other@example.com")
			f.seedOrganization(t, "", tc.members(user, other))

			soleOwner, err := f.repo.IsSoleOwnerWithMembers(ctx, user.UUID)

			require.NoError(t, err)
			assert.Equal(t, tc.want, soleOwner)
		})
	}

	t.Run("personal organization is ignored", func(t *testing.T) {
		truncateTables(ctx, testDB)
		user := f.seedUser(t, "user@example.com")
		f.seedOrganization(t, user.UUID, map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner})

		soleOwner, err := f.repo.IsSoleOwnerWithMembers(ctx, user.UUID)

		require.NoError(t, err)
		assert.False(t, soleOwner)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		_, err := f.repo.IsSoleOwnerWithMembers(ctx, "not-a-uuid")

		require.Error(t, err)
	})
}

func TestOrganizationsPostgresRepository_DeleteSharedWithOnlyMember(t *testing.T) {
	f := setupOrganizationsRepoTest(t)
	ctx := context.Background()

	t.Run("success - deletes only shared organizations where the user is alone", func(t *testing.T) {
		user := f.seedUser(t, "user@example.com")
		other := f.seedUser(t, "other@example.com")
		personal := f.seedOrganization(t, user.UUID, map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner})
		alone := f.seedOrganization(t, "", map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner})
		shared := f.seedOrganization(t, "", map[string]domain.OrganizationRole{user.UUID: domain.OrganizationRoleOwner, other.UUID: domain.OrganizationRoleOwner})
		unrelated := f.seedOrganization(t, "", map[string]domain.OrganizationRole{other.UUID: domain.OrganizationRoleOwner})

		err := f.repo.DeleteSharedWithOnlyMember(ctx, user.UUID)

		require.NoError(t, err)
		assert.True(t, f.organizationExists(t, personal.UUID))
		assert.False(t, f.organizationExists(t, alone.UUID))
		assert.True(t, f.organizationExists(t, shared.UUID))
		assert.True(t, f.organizationExists(t, unrelated.UUID))
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		err := f.repo.DeleteSharedWithOnlyMember(ctx, "not-a-uuid")

		require.Error(t, err)
	})
}
