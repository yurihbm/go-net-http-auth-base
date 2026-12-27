package repositories_test

import (
	"context"
	"testing"
	"time"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/repositories"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type organizationInvitationsRepoFixture struct {
	organizationsRepoFixture
	invitations domain.OrganizationInvitationsRepository
}

func setupOrganizationInvitationsRepoTest(t *testing.T) organizationInvitationsRepoFixture {
	f := setupOrganizationsRepoTest(t)
	return organizationInvitationsRepoFixture{
		organizationsRepoFixture: f,
		invitations:              repositories.NewOrganizationInvitationsPostgresRepository(repositories.NewScopedDB(testDB)),
	}
}

func (f organizationInvitationsRepoFixture) seedInvitation(t *testing.T, inviter *domain.User, organizationUUID string, email string, expiresAt time.Time) *domain.OrganizationInvitation {
	t.Helper()

	invitation, err := f.invitations.Upsert(as(inviter), domain.OrganizationInvitation{
		OrganizationUUID: organizationUUID,
		Email:            email,
		Role:             domain.OrganizationRoleViewer,
		InvitedByUUID:    inviter.UUID,
		ExpiresAt:        expiresAt.Unix(),
	})
	require.NoError(t, err)
	return invitation
}

func inAWeek() time.Time {
	return time.Now().Add(domain.OrganizationInvitationTTL)
}

func TestNewOrganizationInvitationsPostgresRepository(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		assert.NotNil(t, repositories.NewOrganizationInvitationsPostgresRepository(nil))
	})
}

func TestOrganizationInvitationsPostgresRepository_Upsert(t *testing.T) {
	f := setupOrganizationInvitationsRepoTest(t)
	owner := f.seedUser(t, "upsert-owner@example.com")
	organization := f.seedOrganization(t, owner, false, nil)
	expiresAt := inAWeek()

	t.Run("success", func(t *testing.T) {
		invitation, err := f.invitations.Upsert(as(owner), domain.OrganizationInvitation{
			OrganizationUUID: organization.UUID,
			Email:            "invitee@example.com",
			Role:             domain.OrganizationRoleEditor,
			InvitedByUUID:    owner.UUID,
			ExpiresAt:        expiresAt.Unix(),
		})

		require.NoError(t, err)
		assert.NotEmpty(t, invitation.UUID)
		assert.Equal(t, organization.UUID, invitation.OrganizationUUID)
		assert.Equal(t, "invitee@example.com", invitation.Email)
		assert.Equal(t, domain.OrganizationRoleEditor, invitation.Role)
		assert.Equal(t, owner.UUID, invitation.InvitedByUUID)
		assert.Equal(t, expiresAt.Unix(), invitation.ExpiresAt)
		assert.NotZero(t, invitation.CreatedAt)
	})

	t.Run("success - inviting the same email again replaces the invitation", func(t *testing.T) {
		first := f.seedInvitation(t, owner, organization.UUID, "again@example.com", inAWeek())

		second, err := f.invitations.Upsert(as(owner), domain.OrganizationInvitation{
			OrganizationUUID: organization.UUID,
			Email:            "Again@Example.com",
			Role:             domain.OrganizationRoleEditor,
			InvitedByUUID:    owner.UUID,
			ExpiresAt:        inAWeek().Unix(),
		})

		require.NoError(t, err)
		assert.Equal(t, first.UUID, second.UUID)
		assert.Equal(t, domain.OrganizationRoleEditor, second.Role)
	})

	t.Run("error - outsider", func(t *testing.T) {
		outsider := f.seedUser(t, "upsert-outsider@example.com")

		invitation, err := f.invitations.Upsert(as(outsider), domain.OrganizationInvitation{
			OrganizationUUID: organization.UUID,
			Email:            "victim@example.com",
			Role:             domain.OrganizationRoleViewer,
			InvitedByUUID:    outsider.UUID,
			ExpiresAt:        inAWeek().Unix(),
		})

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.notFound", notFoundErr.Error())
		assert.Nil(t, invitation)
	})
}

func TestOrganizationInvitationsPostgresRepository_List(t *testing.T) {
	f := setupOrganizationInvitationsRepoTest(t)
	owner := f.seedUser(t, "list-invitations-owner@example.com")
	organization := f.seedOrganization(t, owner, false, nil)
	first := f.seedInvitation(t, owner, organization.UUID, "first@example.com", inAWeek())
	second := f.seedInvitation(t, owner, organization.UUID, "second@example.com", inAWeek())
	f.seedInvitation(t, owner, organization.UUID, "expired@example.com", time.Now().Add(-time.Hour))

	t.Run("success - pending invitations, newest first", func(t *testing.T) {
		invitations, total, err := f.invitations.List(as(owner), organization.UUID, domain.ListOrganizationInvitationsDTO{Limit: 10})

		require.NoError(t, err)
		assert.Equal(t, int64(2), total)
		require.Len(t, invitations, 2)
		assert.Equal(t, second.UUID, invitations[0].UUID)
		assert.Equal(t, first.UUID, invitations[1].UUID)
	})

	t.Run("success - cursor", func(t *testing.T) {
		invitations, _, err := f.invitations.List(as(owner), organization.UUID, domain.ListOrganizationInvitationsDTO{Cursor: &second.UUID, Limit: 10})

		require.NoError(t, err)
		require.Len(t, invitations, 1)
		assert.Equal(t, first.UUID, invitations[0].UUID)
	})

	t.Run("success - outsider sees nothing", func(t *testing.T) {
		outsider := f.seedUser(t, "list-invitations-outsider@example.com")

		invitations, total, err := f.invitations.List(as(outsider), organization.UUID, domain.ListOrganizationInvitationsDTO{Limit: 10})

		require.NoError(t, err)
		assert.Zero(t, total)
		assert.Empty(t, invitations)
	})

	t.Run("error - invalid cursor", func(t *testing.T) {
		cursor := "bad"

		invitations, _, err := f.invitations.List(as(owner), organization.UUID, domain.ListOrganizationInvitationsDTO{Cursor: &cursor, Limit: 10})

		var validationErr *domain.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Equal(t, "organizations.invalidCursor", validationErr.Error())
		assert.Nil(t, invitations)
	})
}

func TestOrganizationInvitationsPostgresRepository_Delete(t *testing.T) {
	f := setupOrganizationInvitationsRepoTest(t)
	owner := f.seedUser(t, "delete-invitation-owner@example.com")
	organization := f.seedOrganization(t, owner, false, nil)
	other := f.seedOrganization(t, owner, false, nil)

	t.Run("success", func(t *testing.T) {
		invitation := f.seedInvitation(t, owner, organization.UUID, "delete@example.com", inAWeek())

		err := f.invitations.Delete(as(owner), organization.UUID, invitation.UUID)

		require.NoError(t, err)
		invitations, _, err := f.invitations.List(as(owner), organization.UUID, domain.ListOrganizationInvitationsDTO{Limit: 10})
		require.NoError(t, err)
		assert.Empty(t, invitations)
	})

	t.Run("error - invitation of another organization", func(t *testing.T) {
		invitation := f.seedInvitation(t, owner, other.UUID, "other@example.com", inAWeek())

		err := f.invitations.Delete(as(owner), organization.UUID, invitation.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.invitations.notFound", notFoundErr.Error())
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		err := f.invitations.Delete(as(owner), organization.UUID, "bad")

		var validationErr *domain.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Equal(t, "organizations.invitations.invalidUUID", validationErr.Error())
	})
}

func TestOrganizationInvitationsPostgresRepository_ListForCurrentUser(t *testing.T) {
	f := setupOrganizationInvitationsRepoTest(t)
	owner := f.seedUser(t, "mine-owner@example.com")
	invitee := f.seedUser(t, "mine-invitee@example.com")
	organization := f.seedOrganization(t, owner, false, nil)
	invitation := f.seedInvitation(t, owner, organization.UUID, "Mine-Invitee@Example.com", inAWeek())
	expiredOrganization := f.seedOrganization(t, owner, false, nil)
	f.seedInvitation(t, owner, expiredOrganization.UUID, invitee.Email, time.Now().Add(-time.Hour))

	t.Run("success - pending invitations to the current user's email with the organization name", func(t *testing.T) {
		invitations, err := f.invitations.ListForCurrentUser(as(invitee))

		require.NoError(t, err)
		require.Len(t, invitations, 1)
		assert.Equal(t, invitation.UUID, invitations[0].UUID)
		assert.Equal(t, organization.UUID, invitations[0].OrganizationUUID)
		assert.Equal(t, "Acme", invitations[0].OrganizationName)
		assert.Equal(t, domain.OrganizationRoleViewer, invitations[0].Role)
	})

	t.Run("success - someone else sees none", func(t *testing.T) {
		invitations, err := f.invitations.ListForCurrentUser(as(owner))

		require.NoError(t, err)
		assert.Empty(t, invitations)
	})
}

func TestOrganizationInvitationsPostgresRepository_Accept(t *testing.T) {
	f := setupOrganizationInvitationsRepoTest(t)
	owner := f.seedUser(t, "accept-owner@example.com")
	invitee := f.seedUser(t, "accept-invitee@example.com")
	organization := f.seedOrganization(t, owner, false, nil)

	t.Run("success - the invitee becomes a member and the invitation is consumed", func(t *testing.T) {
		invitation := f.seedInvitation(t, owner, organization.UUID, invitee.Email, inAWeek())

		member, err := f.invitations.Accept(as(invitee), invitation.UUID)

		require.NoError(t, err)
		assert.Equal(t, organization.UUID, member.OrganizationUUID)
		assert.Equal(t, invitee.UUID, member.UserUUID)
		assert.Equal(t, domain.OrganizationRoleViewer, member.Role)
		invitations, err := f.invitations.ListForCurrentUser(as(invitee))
		require.NoError(t, err)
		assert.Empty(t, invitations)
	})

	t.Run("error - already a member", func(t *testing.T) {
		invitation := f.seedInvitation(t, owner, organization.UUID, invitee.Email, inAWeek())

		member, err := f.invitations.Accept(as(invitee), invitation.UUID)

		var conflictErr *domain.ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, "organizations.members.conflict", conflictErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - the account is deleted while accepting", func(t *testing.T) {
		ctx := context.Background()
		leaving := f.seedUser(t, "accept-leaving@example.com")
		invitation := f.seedInvitation(t, owner, organization.UUID, leaving.Email, inAWeek())
		tx, err := ownerDB.Begin(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		_, err = tx.Exec(ctx, "DELETE FROM users WHERE uuid = $1", leaving.UUID)
		require.NoError(t, err)

		accepted := make(chan error, 1)
		go func() {
			_, err := f.invitations.Accept(as(leaving), invitation.UUID)
			accepted <- err
		}()
		require.Eventually(t, func() bool {
			var waiting int
			assert.NoError(t, testDB.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'").Scan(&waiting))
			return waiting > 0
		}, 10*time.Second, 10*time.Millisecond)
		require.NoError(t, tx.Commit(ctx))

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, <-accepted, &notFoundErr)
		assert.Equal(t, "organizations.invitations.notFound", notFoundErr.Error())
	})

	t.Run("error - sent to another email", func(t *testing.T) {
		other := f.seedOrganization(t, owner, false, nil)
		invitation := f.seedInvitation(t, owner, other.UUID, "someone-else@example.com", inAWeek())

		member, err := f.invitations.Accept(as(invitee), invitation.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.invitations.notFound", notFoundErr.Error())
		assert.Nil(t, member)
	})

	t.Run("error - expired", func(t *testing.T) {
		other := f.seedOrganization(t, owner, false, nil)
		invitation := f.seedInvitation(t, owner, other.UUID, invitee.Email, time.Now().Add(-time.Minute))

		member, err := f.invitations.Accept(as(invitee), invitation.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Nil(t, member)
	})
}

func TestOrganizationInvitationsPostgresRepository_Decline(t *testing.T) {
	f := setupOrganizationInvitationsRepoTest(t)
	owner := f.seedUser(t, "decline-owner@example.com")
	invitee := f.seedUser(t, "decline-invitee@example.com")
	organization := f.seedOrganization(t, owner, false, nil)

	t.Run("error - someone else cannot decline it", func(t *testing.T) {
		invitation := f.seedInvitation(t, owner, organization.UUID, invitee.Email, inAWeek())
		outsider := f.seedUser(t, "decline-outsider@example.com")

		err := f.invitations.Decline(as(outsider), invitation.UUID)

		var notFoundErr *domain.NotFoundError
		require.ErrorAs(t, err, &notFoundErr)
		assert.Equal(t, "organizations.invitations.notFound", notFoundErr.Error())
	})

	t.Run("success", func(t *testing.T) {
		invitations, err := f.invitations.ListForCurrentUser(as(invitee))
		require.NoError(t, err)
		require.Len(t, invitations, 1)

		err = f.invitations.Decline(as(invitee), invitations[0].UUID)

		require.NoError(t, err)
		invitations, err = f.invitations.ListForCurrentUser(as(invitee))
		require.NoError(t, err)
		assert.Empty(t, invitations)
	})
}
