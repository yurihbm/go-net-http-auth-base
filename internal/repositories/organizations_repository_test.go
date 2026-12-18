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

type organizationsRepoFixture struct {
	repo  domain.OrganizationsRepository
	users domain.UsersRepository
}

func setupOrganizationsRepoTest(t *testing.T) organizationsRepoFixture {
	if testing.Short() {
		t.Skip("Skipping repository tests in short mode.")
	}

	truncateTables(context.Background(), ownerDB)

	return organizationsRepoFixture{
		repo:  repositories.NewOrganizationsPostgresRepository(repositories.NewScopedDB(testDB)),
		users: repositories.NewUsersPostgresRepository(testDB),
	}
}

func as(user *domain.User) context.Context {
	return domain.ContextWithActor(context.Background(), domain.Actor{UUID: user.UUID, Role: user.Role})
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

func (f organizationsRepoFixture) seedAdmin(t *testing.T, email string) *domain.User {
	t.Helper()

	admin, err := f.users.UpdateRole(context.Background(), f.seedUser(t, email).UUID, domain.RoleAdmin)
	require.NoError(t, err)
	return admin
}

// seedOrganization creates an organization owned by owner (personal when
// personal is true) and adds the other members as the owner.
func (f organizationsRepoFixture) seedOrganization(t *testing.T, owner *domain.User, personal bool, members map[*domain.User]domain.OrganizationRole) *domain.Organization {
	t.Helper()

	organization := domain.Organization{Name: "Acme"}
	if personal {
		organization.PersonalOwnerUUID = owner.UUID
	}
	created, err := f.repo.CreateWithOwner(as(owner), organization, owner.UUID)
	require.NoError(t, err)
	for member, role := range members {
		_, err := f.repo.AddMember(as(owner), domain.OrganizationMember{
			OrganizationUUID: created.UUID,
			UserUUID:         member.UUID,
			Role:             role,
		})
		require.NoError(t, err)
	}
	return created
}

func organizationExists(t *testing.T, organizationUUID string) bool {
	t.Helper()

	var exists bool
	err := ownerDB.QueryRow(context.Background(), "SELECT EXISTS (SELECT 1 FROM organizations WHERE uuid = $1)", organizationUUID).Scan(&exists)
	require.NoError(t, err)
	return exists
}

func TestNewOrganizationsPostgresRepository(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		assert.NotNil(t, repositories.NewOrganizationsPostgresRepository(nil))
	})
}

func TestOrganizationsPostgresRepository_CreateWithOwner(t *testing.T) {
	f := setupOrganizationsRepoTest(t)

	t.Run("success - shared organization with its owner", func(t *testing.T) {
		owner := f.seedUser(t, "owner@example.com")

		organization, err := f.repo.CreateWithOwner(as(owner), domain.Organization{Name: "Acme"}, owner.UUID)

		require.NoError(t, err)
		assert.NotEmpty(t, organization.UUID)
		assert.Equal(t, "Acme", organization.Name)
		assert.False(t, organization.Personal)
		assert.Empty(t, organization.PersonalOwnerUUID)
		assert.NotZero(t, organization.CreatedAt)
		assert.NotZero(t, organization.UpdatedAt)
		member, err := f.repo.FindMember(as(owner), organization.UUID, owner.UUID)
		require.NoError(t, err)
		assert.Equal(t, domain.OrganizationRoleOwner, member.Role)
	})

	t.Run("success - personal organization", func(t *testing.T) {
		owner := f.seedUser(t, "personal@example.com")

		organization, err := f.repo.CreateWithOwner(as(owner), domain.Organization{Name: "Personal", PersonalOwnerUUID: owner.UUID}, owner.UUID)

		require.NoError(t, err)
		assert.True(t, organization.Personal)
		assert.Equal(t, owner.UUID, organization.PersonalOwnerUUID)
	})

	t.Run("error - second personal organization for the same user", func(t *testing.T) {
		owner := f.seedUser(t, "twice@example.com")
		f.seedOrganization(t, owner, true, nil)

		organization, err := f.repo.CreateWithOwner(as(owner), domain.Organization{Name: "Again", PersonalOwnerUUID: owner.UUID}, owner.UUID)

		var conflictErr *domain.ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, "organizations.personal.conflict", conflictErr.Error())
		assert.Nil(t, organization)
	})

	t.Run("error - the owner is not the current user", func(t *testing.T) {
		owner := f.seedUser(t, "victim@example.com")
		other := f.seedUser(t, "attacker@example.com")

		organization, err := f.repo.CreateWithOwner(as(other), domain.Organization{Name: "Acme"}, owner.UUID)

		var forbiddenErr *domain.ForbiddenError
		require.ErrorAs(t, err, &forbiddenErr)
		assert.Equal(t, "organizations.forbidden", forbiddenErr.Error())
		assert.Nil(t, organization)
	})

	t.Run("error - no current user", func(t *testing.T) {
		owner := f.seedUser(t, "anonymous@example.com")

		organization, err := f.repo.CreateWithOwner(context.Background(), domain.Organization{Name: "Acme"}, owner.UUID)

		var forbiddenErr *domain.ForbiddenError
		require.ErrorAs(t, err, &forbiddenErr)
		assert.Nil(t, organization)
	})

	t.Run("error - a personal organization of someone else", func(t *testing.T) {
		owner := f.seedUser(t, "self@example.com")
		other := f.seedUser(t, "someone@example.com")

		organization, err := f.repo.CreateWithOwner(as(owner), domain.Organization{Name: "Acme", PersonalOwnerUUID: other.UUID}, owner.UUID)

		var forbiddenErr *domain.ForbiddenError
		require.ErrorAs(t, err, &forbiddenErr)
		assert.Nil(t, organization)
	})

	t.Run("error - invalid owner uuid", func(t *testing.T) {
		organization, err := f.repo.CreateWithOwner(context.Background(), domain.Organization{Name: "Invalid"}, "not-a-uuid")

		var validationErr *domain.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Nil(t, organization)
	})

	t.Run("error - invalid personal owner uuid", func(t *testing.T) {
		organization, err := f.repo.CreateWithOwner(context.Background(), domain.Organization{Name: "Invalid", PersonalOwnerUUID: "not-a-uuid"}, uuid.NewString())

		var validationErr *domain.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Nil(t, organization)
	})

	t.Run("error - canceled context", func(t *testing.T) {
		organization, err := f.repo.CreateWithOwner(canceledContext(), domain.Organization{Name: "Acme"}, uuid.NewString())

		var internalErr *domain.InternalServerError
		require.ErrorAs(t, err, &internalErr)
		assert.Nil(t, organization)
	})
}

func TestOrganizationsPostgresRepository_FindPersonalByOwner(t *testing.T) {
	f := setupOrganizationsRepoTest(t)

	t.Run("success", func(t *testing.T) {
		owner := f.seedUser(t, "owner@example.com")
		personal := f.seedOrganization(t, owner, true, nil)

		organization, err := f.repo.FindPersonalByOwner(as(owner), owner.UUID)

		require.NoError(t, err)
		assert.Equal(t, personal.UUID, organization.UUID)
		assert.True(t, organization.Personal)
	})

	t.Run("success - an admin sees the personal organization of another user", func(t *testing.T) {
		owner := f.seedUser(t, "admin-target@example.com")
		personal := f.seedOrganization(t, owner, true, nil)
		admin := f.seedAdmin(t, "admin@example.com")

		organization, err := f.repo.FindPersonalByOwner(as(admin), owner.UUID)

		require.NoError(t, err)
		assert.Equal(t, personal.UUID, organization.UUID)
	})

	t.Run("error - another user does not see it", func(t *testing.T) {
		owner := f.seedUser(t, "private@example.com")
		f.seedOrganization(t, owner, true, nil)
		other := f.seedUser(t, "curious@example.com")

		organization, err := f.repo.FindPersonalByOwner(as(other), owner.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, organization)
	})

	t.Run("error - without a current user nothing is visible", func(t *testing.T) {
		owner := f.seedUser(t, "hidden@example.com")
		f.seedOrganization(t, owner, true, nil)

		organization, err := f.repo.FindPersonalByOwner(context.Background(), owner.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, organization)
	})

	t.Run("error - a demoted admin loses access at once", func(t *testing.T) {
		owner := f.seedUser(t, "demotion-target@example.com")
		f.seedOrganization(t, owner, true, nil)
		admin := f.seedAdmin(t, "demoted@example.com")
		ctx := as(admin)
		_, err := f.users.UpdateRole(context.Background(), admin.UUID, domain.RoleUser)
		require.NoError(t, err)

		organization, err := f.repo.FindPersonalByOwner(ctx, owner.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, organization)
	})

	t.Run("error - not found", func(t *testing.T) {
		user := f.seedUser(t, "no-personal@example.com")

		organization, err := f.repo.FindPersonalByOwner(as(user), user.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.notFound", notFoundErr.Error())
		assert.Nil(t, organization)
	})

	t.Run("error - deleted with its owner", func(t *testing.T) {
		owner := f.seedUser(t, "deleted@example.com")
		personal := f.seedOrganization(t, owner, true, nil)

		require.NoError(t, f.users.Delete(context.Background(), owner.UUID))

		assert.False(t, organizationExists(t, personal.UUID))
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		organization, err := f.repo.FindPersonalByOwner(context.Background(), "not-a-uuid")

		require.Error(t, err)
		assert.Nil(t, organization)
	})
}

func TestOrganizationsPostgresRepository_AddMember(t *testing.T) {
	f := setupOrganizationsRepoTest(t)

	t.Run("success - added by the owner", func(t *testing.T) {
		owner := f.seedUser(t, "owner@example.com")
		user := f.seedUser(t, "member@example.com")
		organization := f.seedOrganization(t, owner, false, nil)

		member, err := f.repo.AddMember(as(owner), domain.OrganizationMember{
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
		owner := f.seedUser(t, "dup-owner@example.com")
		user := f.seedUser(t, "duplicate@example.com")
		organization := f.seedOrganization(t, owner, false, map[*domain.User]domain.OrganizationRole{user: domain.OrganizationRoleViewer})

		member, err := f.repo.AddMember(as(owner), domain.OrganizationMember{
			OrganizationUUID: organization.UUID,
			UserUUID:         user.UUID,
			Role:             domain.OrganizationRoleEditor,
		})

		var conflictErr *domain.ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, "organizations.members.conflict", conflictErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - a non-member cannot join on their own", func(t *testing.T) {
		owner := f.seedUser(t, "closed-owner@example.com")
		intruder := f.seedUser(t, "intruder@example.com")
		organization := f.seedOrganization(t, owner, false, nil)

		member, err := f.repo.AddMember(as(intruder), domain.OrganizationMember{
			OrganizationUUID: organization.UUID,
			UserUUID:         intruder.UUID,
			Role:             domain.OrganizationRoleOwner,
		})

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.notFound", notFoundErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - organization does not exist", func(t *testing.T) {
		user := f.seedUser(t, "orphan@example.com")

		member, err := f.repo.AddMember(as(user), domain.OrganizationMember{
			OrganizationUUID: uuid.NewString(),
			UserUUID:         user.UUID,
			Role:             domain.OrganizationRoleViewer,
		})

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, member)
	})

	t.Run("error - invalid organization uuid", func(t *testing.T) {
		member, err := f.repo.AddMember(context.Background(), domain.OrganizationMember{OrganizationUUID: "not-a-uuid", UserUUID: uuid.NewString()})

		require.Error(t, err)
		assert.Nil(t, member)
	})
}

func TestOrganizationsPostgresRepository_FindMember(t *testing.T) {
	f := setupOrganizationsRepoTest(t)

	t.Run("success - a member sees another member", func(t *testing.T) {
		owner := f.seedUser(t, "owner@example.com")
		viewer := f.seedUser(t, "viewer@example.com")
		organization := f.seedOrganization(t, owner, false, map[*domain.User]domain.OrganizationRole{viewer: domain.OrganizationRoleViewer})

		member, err := f.repo.FindMember(as(viewer), organization.UUID, owner.UUID)

		require.NoError(t, err)
		assert.Equal(t, domain.OrganizationRoleOwner, member.Role)
	})

	t.Run("error - not a member", func(t *testing.T) {
		owner := f.seedUser(t, "lonely@example.com")
		user := f.seedUser(t, "outsider@example.com")
		organization := f.seedOrganization(t, owner, false, nil)

		member, err := f.repo.FindMember(as(owner), organization.UUID, user.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.members.notFound", notFoundErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - an outsider does not see the members", func(t *testing.T) {
		owner := f.seedUser(t, "secret-owner@example.com")
		outsider := f.seedUser(t, "peeker@example.com")
		organization := f.seedOrganization(t, owner, false, nil)

		member, err := f.repo.FindMember(as(outsider), organization.UUID, owner.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, member)
	})

	t.Run("error - not found after the user is deleted", func(t *testing.T) {
		owner := f.seedUser(t, "stays@example.com")
		user := f.seedUser(t, "gone@example.com")
		organization := f.seedOrganization(t, owner, false, map[*domain.User]domain.OrganizationRole{user: domain.OrganizationRoleEditor})
		require.NoError(t, f.users.Delete(context.Background(), user.UUID))

		member, err := f.repo.FindMember(as(owner), organization.UUID, user.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, member)
		assert.True(t, organizationExists(t, organization.UUID))
	})

	t.Run("error - invalid user uuid", func(t *testing.T) {
		member, err := f.repo.FindMember(context.Background(), uuid.NewString(), "not-a-uuid")

		require.Error(t, err)
		assert.Nil(t, member)
	})
}

func TestOrganizationsPostgresRepository_IsSoleOwnerWithMembers(t *testing.T) {
	f := setupOrganizationsRepoTest(t)

	cases := []struct {
		name         string
		userIsOwner  bool
		otherRole    domain.OrganizationRole
		otherIsAdded bool
		want         bool
	}{
		{name: "sole owner with another member", userIsOwner: true, otherRole: domain.OrganizationRoleViewer, otherIsAdded: true, want: true},
		{name: "one of two owners", userIsOwner: true, otherRole: domain.OrganizationRoleOwner, otherIsAdded: true, want: false},
		{name: "only member", userIsOwner: true, want: false},
		{name: "editor of an organization owned by someone else", userIsOwner: false, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			truncateTables(context.Background(), ownerDB)
			user := f.seedUser(t, "user@example.com")
			other := f.seedUser(t, "other@example.com")
			if tc.userIsOwner {
				members := map[*domain.User]domain.OrganizationRole{}
				if tc.otherIsAdded {
					members[other] = tc.otherRole
				}
				f.seedOrganization(t, user, false, members)
			} else {
				f.seedOrganization(t, other, false, map[*domain.User]domain.OrganizationRole{user: domain.OrganizationRoleEditor})
			}

			soleOwner, err := f.repo.IsSoleOwnerWithMembers(as(user), user.UUID)

			require.NoError(t, err)
			assert.Equal(t, tc.want, soleOwner)
		})
	}

	t.Run("personal organization is ignored", func(t *testing.T) {
		truncateTables(context.Background(), ownerDB)
		user := f.seedUser(t, "user@example.com")
		f.seedOrganization(t, user, true, nil)

		soleOwner, err := f.repo.IsSoleOwnerWithMembers(as(user), user.UUID)

		require.NoError(t, err)
		assert.False(t, soleOwner)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		_, err := f.repo.IsSoleOwnerWithMembers(context.Background(), "not-a-uuid")

		require.Error(t, err)
	})
}

func TestOrganizationsPostgresRepository_DeleteSharedWithOnlyMember(t *testing.T) {
	f := setupOrganizationsRepoTest(t)

	t.Run("success - deletes only shared organizations where the user is alone", func(t *testing.T) {
		truncateTables(context.Background(), ownerDB)
		user := f.seedUser(t, "user@example.com")
		other := f.seedUser(t, "other@example.com")
		personal := f.seedOrganization(t, user, true, nil)
		alone := f.seedOrganization(t, user, false, nil)
		shared := f.seedOrganization(t, user, false, map[*domain.User]domain.OrganizationRole{other: domain.OrganizationRoleOwner})
		unrelated := f.seedOrganization(t, other, false, nil)

		err := f.repo.DeleteSharedWithOnlyMember(as(user), user.UUID)

		require.NoError(t, err)
		assert.True(t, organizationExists(t, personal.UUID))
		assert.False(t, organizationExists(t, alone.UUID))
		assert.True(t, organizationExists(t, shared.UUID))
		assert.True(t, organizationExists(t, unrelated.UUID))
	})

	t.Run("success - another user cannot delete them", func(t *testing.T) {
		truncateTables(context.Background(), ownerDB)
		user := f.seedUser(t, "user@example.com")
		other := f.seedUser(t, "other@example.com")
		alone := f.seedOrganization(t, user, false, nil)

		err := f.repo.DeleteSharedWithOnlyMember(as(other), user.UUID)

		require.NoError(t, err)
		assert.True(t, organizationExists(t, alone.UUID))
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		err := f.repo.DeleteSharedWithOnlyMember(context.Background(), "not-a-uuid")

		require.Error(t, err)
	})
}
