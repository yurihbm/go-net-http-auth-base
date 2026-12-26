package controllers_test

import (
	"errors"
	"net/http"
	"testing"

	"go-net-http-auth-base/internal/controllers"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/mocks"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const testInvitationUUID = "0190a1b2-0000-7000-8000-000000000003"

type organizationInvitationsControllerMocks struct {
	service *mocks.OrganizationInvitationsServiceMock
	audit   *mocks.AuditServiceMock
	auth    *mocks.AuthMiddlewareMock
}

func newTestOrganizationInvitationsController() (*controllers.OrganizationInvitationsController, organizationInvitationsControllerMocks) {
	m := organizationInvitationsControllerMocks{
		service: new(mocks.OrganizationInvitationsServiceMock),
		audit:   new(mocks.AuditServiceMock),
		auth:    new(mocks.AuthMiddlewareMock),
	}
	return controllers.NewOrganizationInvitationsController(m.service, m.audit, m.auth), m
}

func matchInvitationAudit(action string, status string, resourceUUID string, changes any) any {
	return mock.MatchedBy(func(d domain.CreateAuditLogDTO) bool {
		return d.Action == action &&
			d.ResourceType == domain.AuditResourceOrganizationInvitation &&
			d.Status == status &&
			d.ResourceUUID == resourceUUID &&
			d.ActorUUID != nil && *d.ActorUUID == testOrganizationActorUUID &&
			assert.ObjectsAreEqual(changes, d.Changes) &&
			(status == domain.AuditStatusSuccess) == (d.FailureReason == nil)
	})
}

func TestNewOrganizationInvitationsController(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		controller, _ := newTestOrganizationInvitationsController()

		assert.NotNil(t, controller)
	})
}

func TestOrganizationInvitationsController_RegisterRoutes(t *testing.T) {
	t.Run("success - every route is authenticated", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.auth.On("Use", mock.Anything).Return(mock.Anything)

		controller.RegisterRoutes(http.NewServeMux())

		m.auth.AssertNumberOfCalls(t, "Use", 6)
	})
}

func TestOrganizationInvitationsController_CreateOrganizationInvitation(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID}
	dto := domain.CreateOrganizationInvitationDTO{Email: "invitee@example.com", Role: domain.OrganizationRoleViewer}
	changes := map[string]any{"organization_uuid": testOrganizationUUID, "email": dto.Email, "role": dto.Role}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		created := &domain.OrganizationInvitation{UUID: testInvitationUUID, OrganizationUUID: testOrganizationUUID, Email: dto.Email, Role: dto.Role}
		m.service.On("Create", testOrganizationActor, testOrganizationUUID, dto).Return(created, nil).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationCreate, domain.AuditStatusSuccess, testInvitationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations/x/invitations", dto, pathValues)

		controller.CreateOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusCreated, w.Code)
		response := decodeBody[domain.OrganizationInvitation](t, w)
		assert.Equal(t, "organizations.invitations.create.success", response.Message)
		assert.Equal(t, *created, response.Data)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("POST", "/organizations/bad/invitations", dto, map[string]string{"organizationUUID": "bad"})

		controller.CreateOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "Create", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - owner role cannot be invited", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("POST", "/organizations/x/invitations", map[string]string{"email": "invitee@example.com", "role": "owner"}, pathValues)

		controller.CreateOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.NotEmpty(t, decodeBody[any](t, w).Details["role"])
		m.service.AssertNotCalled(t, "Create", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - invalid email", func(t *testing.T) {
		controller, _ := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("POST", "/organizations/x/invitations", map[string]string{"email": "nope", "role": "viewer"}, pathValues)

		controller.CreateOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.NotEmpty(t, decodeBody[any](t, w).Details["email"])
	})

	t.Run("error - personal organization is audited", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("Create", testOrganizationActor, testOrganizationUUID, dto).Return(nil, domain.NewConflictError("organizations.personal.members")).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationCreate, domain.AuditStatusFailure, "", changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations/x/invitations", dto, pathValues)

		controller.CreateOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusConflict, w.Code)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationInvitationsController_ListOrganizationInvitations(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		items := []domain.OrganizationInvitation{{UUID: testInvitationUUID}}
		m.service.On("List", testOrganizationActor, testOrganizationUUID, domain.ListOrganizationInvitationsDTO{Limit: 20}).
			Return(&domain.Page[domain.OrganizationInvitation]{Items: items, Total: 1}, nil).Once()
		w, req := newOrganizationsRequest("GET", "/organizations/x/invitations", nil, pathValues)

		controller.ListOrganizationInvitations(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[[]domain.OrganizationInvitation](t, w)
		assert.Equal(t, "organizations.invitations.list.success", response.Message)
		assert.Equal(t, items, response.Data)
		require.NotNil(t, response.Meta)
		assert.Equal(t, int64(1), response.Meta.Total)
	})

	t.Run("error - invalid limit", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("GET", "/organizations/x/invitations?limit=0", nil, pathValues)

		controller.ListOrganizationInvitations(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "organizations.invitations.list.badRequest", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "List", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("GET", "/organizations/bad/invitations", nil, map[string]string{"organizationUUID": "bad"})

		controller.ListOrganizationInvitations(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "List", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - forbidden", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("List", mock.Anything, mock.Anything, mock.Anything).Return(nil, domain.NewForbiddenError("organizations.forbidden")).Once()
		w, req := newOrganizationsRequest("GET", "/organizations/x/invitations", nil, pathValues)

		controller.ListOrganizationInvitations(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
	})
}

func TestOrganizationInvitationsController_DeleteOrganizationInvitation(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID, "invitationUUID": testInvitationUUID}
	changes := map[string]any{"organization_uuid": testOrganizationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("Delete", testOrganizationActor, testOrganizationUUID, testInvitationUUID).Return(nil).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationDelete, domain.AuditStatusSuccess, testInvitationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("DELETE", "/organizations/x/invitations/y", nil, pathValues)

		controller.DeleteOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusNoContent, w.Code)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid invitation uuid", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("DELETE", "/organizations/x/invitations/bad", nil, map[string]string{"organizationUUID": testOrganizationUUID, "invitationUUID": "bad"})

		controller.DeleteOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "organizations.invitations.invalidUUID", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - not found is audited", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("Delete", testOrganizationActor, testOrganizationUUID, testInvitationUUID).Return(domain.NewNotFoundError("organizations.invitations.notFound")).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationDelete, domain.AuditStatusFailure, testInvitationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("DELETE", "/organizations/x/invitations/y", nil, pathValues)

		controller.DeleteOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationInvitationsController_ListMyOrganizationInvitations(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		items := []domain.OrganizationInvitationDetails{{UUID: testInvitationUUID, OrganizationName: "Acme"}}
		m.service.On("ListMine").Return(items, nil).Once()
		w, req := newOrganizationsRequest("GET", "/users/me/organization-invitations", nil, nil)

		controller.ListMyOrganizationInvitations(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[[]domain.OrganizationInvitationDetails](t, w)
		assert.Equal(t, "organizations.invitations.list.success", response.Message)
		assert.Equal(t, items, response.Data)
	})

	t.Run("error - service failure", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("ListMine").Return(nil, errors.New("boom")).Once()
		w, req := newOrganizationsRequest("GET", "/users/me/organization-invitations", nil, nil)

		controller.ListMyOrganizationInvitations(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

func TestOrganizationInvitationsController_AcceptOrganizationInvitation(t *testing.T) {
	pathValues := map[string]string{"invitationUUID": testInvitationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		member := &domain.OrganizationMember{OrganizationUUID: testOrganizationUUID, UserUUID: testOrganizationActorUUID, Role: domain.OrganizationRoleViewer}
		m.service.On("Accept", testInvitationUUID).Return(member, nil).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationAccept, domain.AuditStatusSuccess, testInvitationUUID, nil)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations/invitations/x/accept", nil, pathValues)

		controller.AcceptOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[domain.OrganizationMember](t, w)
		assert.Equal(t, "organizations.invitations.accept.success", response.Message)
		assert.Equal(t, *member, response.Data)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("POST", "/organizations/invitations/bad/accept", nil, map[string]string{"invitationUUID": "bad"})

		controller.AcceptOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "Accept", mock.Anything)
	})

	t.Run("error - already a member is audited", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("Accept", testInvitationUUID).Return(nil, domain.NewConflictError("organizations.members.conflict")).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationAccept, domain.AuditStatusFailure, testInvitationUUID, nil)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations/invitations/x/accept", nil, pathValues)

		controller.AcceptOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusConflict, w.Code)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationInvitationsController_DeclineOrganizationInvitation(t *testing.T) {
	pathValues := map[string]string{"invitationUUID": testInvitationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("Decline", testInvitationUUID).Return(nil).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationDecline, domain.AuditStatusSuccess, testInvitationUUID, nil)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations/invitations/x/decline", nil, pathValues)

		controller.DeclineOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusNoContent, w.Code)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		w, req := newOrganizationsRequest("POST", "/organizations/invitations/bad/decline", nil, map[string]string{"invitationUUID": "bad"})

		controller.DeclineOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "Decline", mock.Anything)
	})

	t.Run("error - not found is audited", func(t *testing.T) {
		controller, m := newTestOrganizationInvitationsController()
		m.service.On("Decline", testInvitationUUID).Return(domain.NewNotFoundError("organizations.invitations.notFound")).Once()
		m.audit.On("Log", matchInvitationAudit(domain.AuditActionOrganizationInvitationDecline, domain.AuditStatusFailure, testInvitationUUID, nil)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations/invitations/x/decline", nil, pathValues)

		controller.DeclineOrganizationInvitation(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
		m.audit.AssertExpectations(t)
	})
}
