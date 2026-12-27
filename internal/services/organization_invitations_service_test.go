package services_test

import (
	"context"
	"errors"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/mocks"
	"go-net-http-auth-base/internal/services"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	testInvitationUUID     = "0190a1b2-0000-7000-8000-000000000003"
	testInvitationSendKey  = "organization-invitation:invitee@example.com"
	testInvitationOrgName  = "Acme"
	testInvitationEmail    = "invitee@example.com"
	testInvitationRawEmail = "  Invitee@Example.com "
)

type organizationInvitationsMocks struct {
	repo          *mocks.OrganizationInvitationsRepositoryMock
	organizations *mocks.OrganizationsServiceMock
	limiter       *mocks.EmailSendLimiterMock
	emails        *mocks.EmailVerificationServiceMock
}

func newTestOrganizationInvitationsService() (domain.OrganizationInvitationsService, organizationInvitationsMocks) {
	m := organizationInvitationsMocks{
		repo:          new(mocks.OrganizationInvitationsRepositoryMock),
		organizations: new(mocks.OrganizationsServiceMock),
		limiter:       new(mocks.EmailSendLimiterMock),
		emails:        new(mocks.EmailVerificationServiceMock),
	}
	return services.NewOrganizationInvitationsService(m.repo, m.organizations, m.limiter, m.emails, testClock), m
}

func expectInvitationAccess(m organizationInvitationsMocks, role domain.OrganizationRole) {
	m.organizations.On("ResolveAccess", organizationUser, testOrganizationUUID).
		Return(&domain.OrganizationAccess{OrganizationUUID: testOrganizationUUID, Role: role}, nil).Once()
}

func expectInvitationOrganization(m organizationInvitationsMocks, personal bool) {
	m.organizations.On("Get", organizationUser, testOrganizationUUID).
		Return(&domain.Organization{UUID: testOrganizationUUID, Name: testInvitationOrgName, Personal: personal}, nil).Once()
}

func TestNewOrganizationInvitationsService(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, _ := newTestOrganizationInvitationsService()
		assert.NotNil(t, service)
	})
}

func TestOrganizationInvitationsService_Create(t *testing.T) {
	dto := domain.CreateOrganizationInvitationDTO{Email: testInvitationRawEmail, Role: domain.OrganizationRoleEditor}
	stored := domain.OrganizationInvitation{
		OrganizationUUID: testOrganizationUUID,
		Email:            testInvitationEmail,
		Role:             domain.OrganizationRoleEditor,
		InvitedByUUID:    organizationUser.UUID,
		ExpiresAt:        testNow.Add(domain.OrganizationInvitationTTL).Unix(),
	}
	created := &domain.OrganizationInvitation{UUID: testInvitationUUID, OrganizationUUID: testOrganizationUUID, Email: testInvitationEmail}

	t.Run("success - normalizes the email, stores it for 7 days and emails the invitee", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		expectInvitationOrganization(m, false)
		m.limiter.On("ReserveSend", testInvitationSendKey, domain.EmailSendCooldown, domain.EmailSendWindow, domain.EmailMaxSendsPerWindow).Return(nil).Once()
		m.repo.On("Upsert", stored).Return(created, nil).Once()
		m.emails.On("SendOrganizationInvitation", testInvitationEmail, testInvitationOrgName).Return(nil).Once()

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		require.NoError(t, err)
		assert.Equal(t, created, invitation)
		m.emails.AssertExpectations(t)
	})

	t.Run("error - a failed send deletes the invitation", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		expectInvitationOrganization(m, false)
		m.limiter.On("ReserveSend", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		m.repo.On("Upsert", stored).Return(created, nil).Once()
		m.emails.On("SendOrganizationInvitation", testInvitationEmail, testInvitationOrgName).Return(errors.New("smtp down")).Once()
		m.repo.On("Delete", testOrganizationUUID, testInvitationUUID).Return(nil).Once()

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		assertErrorKey[*domain.InternalServerError](t, err, "organizations.invitations.sendFailed")
		assert.Nil(t, invitation)
		m.repo.AssertExpectations(t)
	})

	t.Run("error - editor cannot invite", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleEditor)

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		assert.Nil(t, invitation)
		m.repo.AssertNotCalled(t, "Upsert", mock.Anything)
	})

	t.Run("error - personal organization", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		expectInvitationOrganization(m, true)

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		assertErrorKey[*domain.ConflictError](t, err, "organizations.personal.members")
		assert.Nil(t, invitation)
		m.limiter.AssertNotCalled(t, "ReserveSend", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - not a member", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		m.organizations.On("ResolveAccess", organizationUser, testOrganizationUUID).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, invitation)
	})

	t.Run("error - send limit reached", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		expectInvitationOrganization(m, false)
		limitErr := domain.NewTooManyRequestsError("auth.email.tooManySends")
		m.limiter.On("ReserveSend", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(limitErr).Once()

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		assert.ErrorIs(t, err, limitErr)
		assert.Nil(t, invitation)
		m.repo.AssertNotCalled(t, "Upsert", mock.Anything)
	})

	t.Run("error - storing fails", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		expectInvitationOrganization(m, false)
		m.limiter.On("ReserveSend", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		m.repo.On("Upsert", stored).Return(nil, errors.New("boom")).Once()

		invitation, err := service.Create(context.Background(), organizationUser, testOrganizationUUID, dto)

		require.EqualError(t, err, "boom")
		assert.Nil(t, invitation)
		m.emails.AssertNotCalled(t, "SendOrganizationInvitation", mock.Anything, mock.Anything)
	})
}

func TestOrganizationInvitationsService_List(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		items := []domain.OrganizationInvitation{{UUID: "b"}, {UUID: "a"}}
		m.repo.On("List", testOrganizationUUID, domain.ListOrganizationInvitationsDTO{Limit: 2}).Return(items, int64(2), nil).Once()

		page, err := service.List(context.Background(), organizationUser, testOrganizationUUID, domain.ListOrganizationInvitationsDTO{Limit: 1})

		require.NoError(t, err)
		assert.Equal(t, items[:1], page.Items)
		require.NotNil(t, page.NextCursor)
		assert.Equal(t, "b", *page.NextCursor)
	})

	t.Run("error - viewer cannot list", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleViewer)

		page, err := service.List(context.Background(), organizationUser, testOrganizationUUID, domain.ListOrganizationInvitationsDTO{Limit: 1})

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		assert.Nil(t, page)
	})

	t.Run("error - repository", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		m.repo.On("List", mock.Anything, mock.Anything).Return(nil, int64(0), errors.New("boom")).Once()

		page, err := service.List(context.Background(), organizationUser, testOrganizationUUID, domain.ListOrganizationInvitationsDTO{Limit: 1})

		require.Error(t, err)
		assert.Nil(t, page)
	})
}

func TestOrganizationInvitationsService_Delete(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleOwner)
		m.repo.On("Delete", testOrganizationUUID, testInvitationUUID).Return(nil).Once()

		err := service.Delete(context.Background(), organizationUser, testOrganizationUUID, testInvitationUUID)

		require.NoError(t, err)
		m.repo.AssertExpectations(t)
	})

	t.Run("error - editor cannot delete", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		expectInvitationAccess(m, domain.OrganizationRoleEditor)

		err := service.Delete(context.Background(), organizationUser, testOrganizationUUID, testInvitationUUID)

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		m.repo.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything)
	})
}

func TestOrganizationInvitationsService_ListMine(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		items := []domain.OrganizationInvitationDetails{{OrganizationName: testInvitationOrgName}}
		m.repo.On("ListForCurrentUser").Return(items, nil).Once()

		invitations, err := service.ListMine(context.Background())

		require.NoError(t, err)
		assert.Equal(t, items, invitations)
	})
}

func TestOrganizationInvitationsService_Accept(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		member := &domain.OrganizationMember{OrganizationUUID: testOrganizationUUID, Role: domain.OrganizationRoleViewer}
		m.repo.On("Accept", testInvitationUUID).Return(member, nil).Once()

		accepted, err := service.Accept(context.Background(), testInvitationUUID)

		require.NoError(t, err)
		assert.Equal(t, member, accepted)
	})

	t.Run("error - not found", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		m.repo.On("Accept", testInvitationUUID).Return(nil, domain.NewNotFoundError("organizations.invitations.notFound")).Once()

		accepted, err := service.Accept(context.Background(), testInvitationUUID)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.invitations.notFound")
		assert.Nil(t, accepted)
	})
}

func TestOrganizationInvitationsService_Decline(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, m := newTestOrganizationInvitationsService()
		m.repo.On("Decline", testInvitationUUID).Return(nil).Once()

		err := service.Decline(context.Background(), testInvitationUUID)

		require.NoError(t, err)
		m.repo.AssertExpectations(t)
	})
}
