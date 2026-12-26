package integration_test

import (
	"context"
	"errors"
	"sync"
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

	// holds the first deletion open after its ownership check, so the second
	// change runs while the first is uncommitted.
	raceAccountDeletion := func(t *testing.T, deleteFirst func(service domain.UsersService) error, second func() error) (error, error) {
		t.Helper()
		blocking := blockingOrganizationsRepository{OrganizationsRepository: f.organizations, reached: make(chan struct{}), release: make(chan struct{})}
		release := sync.OnceFunc(func() { close(blocking.release) })
		t.Cleanup(release)

		firstDone := make(chan error, 1)
		go func() {
			firstDone <- deleteFirst(services.NewUserService(f.users, blocking, f.transactor, time.Now))
		}()
		<-blocking.reached

		secondDone := make(chan error, 1)
		go func() { secondDone <- second() }()
		require.Eventually(t, func() bool {
			var waiting int
			assert.NoError(t, testDB.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'").Scan(&waiting))
			return waiting > 0 || len(secondDone) > 0
		}, 10*time.Second, 10*time.Millisecond)
		release()

		return <-firstDone, <-secondDone
	}

	countOwners := func(t *testing.T, organization *domain.Organization) int {
		t.Helper()
		var owners int
		require.NoError(t, ownerDB.QueryRow(ctx, "SELECT count(*) FROM organization_members WHERE organization_uuid = $1 AND role = 'owner'", organization.UUID).Scan(&owners))
		return owners
	}

	seedTwoOwners := func(t *testing.T) (user, other, admin *domain.User, organization *domain.Organization) {
		t.Helper()
		truncateTables(ctx, ownerDB)
		user, other, admin = seedUsers(t)
		organization = seedSharedOrganization(t, user, map[*domain.User]domain.OrganizationRole{
			other: domain.OrganizationRoleOwner,
			admin: domain.OrganizationRoleViewer,
		})
		return user, other, admin, organization
	}

	deleteAs := func(service domain.UsersService, actor, target *domain.User) error {
		return service.Delete(asActor(actor), domain.Actor{UUID: actor.UUID, Role: actor.Role}, target.UUID)
	}

	for name, byAdmin := range map[string]bool{
		"error - two owners deleting their accounts at once keep one owner": false,
		"error - an admin deleting both owners at once keeps one owner":     true,
	} {
		t.Run(name, func(t *testing.T) {
			user, other, admin, organization := seedTwoOwners(t)
			firstActor, secondActor := user, other
			if byAdmin {
				firstActor, secondActor = admin, admin
			}

			firstErr, secondErr := raceAccountDeletion(t,
				func(s domain.UsersService) error { return deleteAs(s, firstActor, user) },
				func() error { return deleteAs(service, secondActor, other) },
			)

			require.NoError(t, firstErr)
			var conflictErr *domain.ConflictError
			require.ErrorAs(t, secondErr, &conflictErr)
			assert.Equal(t, "users.delete.soleOrganizationOwner", conflictErr.Error())
			assert.Equal(t, 1, countOwners(t, organization))
		})
	}

	t.Run("error - an owner leaving while the other deletes their account stays", func(t *testing.T) {
		user, other, _, organization := seedTwoOwners(t)
		organizationsService := services.NewOrganizationsService(f.organizations, f.transactor)

		deleteErr, leaveErr := raceAccountDeletion(t,
			func(s domain.UsersService) error { return deleteAs(s, user, user) },
			func() error {
				return organizationsService.RemoveMember(asActor(other), domain.Actor{UUID: other.UUID, Role: other.Role}, organization.UUID, other.UUID)
			},
		)

		require.NoError(t, deleteErr)
		var conflictErr *domain.ConflictError
		require.ErrorAs(t, leaveErr, &conflictErr)
		assert.Equal(t, "organizations.members.lastOwner", conflictErr.Error())
		assert.Equal(t, 1, countOwners(t, organization))
	})
	t.Run("error - a member being deleted cannot become the only owner", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, other, admin := seedUsers(t)
		organization := seedSharedOrganization(t, other, map[*domain.User]domain.OrganizationRole{
			user:  domain.OrganizationRoleEditor,
			admin: domain.OrganizationRoleViewer,
		})
		organizationsService := services.NewOrganizationsService(f.organizations, f.transactor)
		otherActor := domain.Actor{UUID: other.UUID, Role: other.Role}

		deleteErr, changesErr := raceAccountDeletion(t,
			func(s domain.UsersService) error { return deleteAs(s, user, user) },
			func() error {
				_, promoteErr := organizationsService.UpdateMemberRole(asActor(other), otherActor, organization.UUID, user.UUID, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleOwner})
				leaveErr := organizationsService.RemoveMember(asActor(other), otherActor, organization.UUID, other.UUID)
				return errors.Join(promoteErr, leaveErr)
			},
		)

		require.NoError(t, deleteErr)
		require.Equal(t, 1, countOwners(t, organization))
		var notFoundErr *domain.NotFoundError
		assert.ErrorAs(t, changesErr, &notFoundErr)
		var conflictErr *domain.ConflictError
		require.ErrorAs(t, changesErr, &conflictErr)
		assert.Equal(t, "organizations.members.lastOwner", conflictErr.Error())
	})
	t.Run("error - a member added during the deletion cannot become the only owner", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, other, admin := seedUsers(t)
		organization := seedSharedOrganization(t, other, map[*domain.User]domain.OrganizationRole{admin: domain.OrganizationRoleViewer})
		organizationsService := services.NewOrganizationsService(f.organizations, f.transactor)
		otherActor := domain.Actor{UUID: other.UUID, Role: other.Role}

		deleteErr, changesErr := raceAccountDeletion(t,
			func(s domain.UsersService) error { return deleteAs(s, user, user) },
			func() error {
				_, addErr := f.organizations.AddMember(asActor(other), domain.OrganizationMember{OrganizationUUID: organization.UUID, UserUUID: user.UUID, Role: domain.OrganizationRoleEditor})
				_, promoteErr := organizationsService.UpdateMemberRole(asActor(other), otherActor, organization.UUID, user.UUID, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleOwner})
				leaveErr := organizationsService.RemoveMember(asActor(other), otherActor, organization.UUID, other.UUID)
				return errors.Join(addErr, promoteErr, leaveErr)
			},
		)

		require.NoError(t, deleteErr)
		require.Equal(t, 1, countOwners(t, organization))
		var notFoundErr *domain.NotFoundError
		assert.ErrorAs(t, changesErr, &notFoundErr)
	})
	t.Run("error - an invitation accepted during the deletion cannot make the user the only owner", func(t *testing.T) {
		truncateTables(ctx, ownerDB)
		user, other, admin := seedUsers(t)
		organization := seedSharedOrganization(t, other, map[*domain.User]domain.OrganizationRole{admin: domain.OrganizationRoleViewer})
		organizationsService := services.NewOrganizationsService(f.organizations, f.transactor)
		invitations := repositories.NewOrganizationInvitationsPostgresRepository(repositories.NewScopedDB(testDB))
		invitation, err := invitations.Upsert(asActor(other), domain.OrganizationInvitation{
			OrganizationUUID: organization.UUID,
			Email:            user.Email,
			Role:             domain.OrganizationRoleEditor,
			InvitedByUUID:    other.UUID,
			ExpiresAt:        time.Now().Add(time.Hour).Unix(),
		})
		require.NoError(t, err)
		otherActor := domain.Actor{UUID: other.UUID, Role: other.Role}

		var acceptErr error
		deleteErr, changesErr := raceAccountDeletion(t,
			func(s domain.UsersService) error { return deleteAs(s, user, user) },
			func() error {
				_, acceptErr = invitations.Accept(asActor(user), invitation.UUID)
				_, promoteErr := organizationsService.UpdateMemberRole(asActor(other), otherActor, organization.UUID, user.UUID, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleOwner})
				leaveErr := organizationsService.RemoveMember(asActor(other), otherActor, organization.UUID, other.UUID)
				return errors.Join(acceptErr, promoteErr, leaveErr)
			},
		)

		require.NoError(t, deleteErr)
		require.Equal(t, 1, countOwners(t, organization))
		assert.Error(t, changesErr)
		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, acceptErr, &notFoundErr)
		assert.Equal(t, "organizations.invitations.notFound", notFoundErr.Error())
	})
}

type blockingOrganizationsRepository struct {
	domain.OrganizationsRepository
	reached chan struct{}
	release chan struct{}
}

func (r blockingOrganizationsRepository) DeleteSharedWithOnlyMember(ctx context.Context, userUUID string) error {
	close(r.reached)
	<-r.release
	return r.OrganizationsRepository.DeleteSharedWithOnlyMember(ctx, userUUID)
}
