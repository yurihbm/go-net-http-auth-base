package controllers_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-net-http-auth-base/internal/controllers"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/mocks"
	"go-net-http-auth-base/internal/shared"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	testOrganizationUUID       = "0190a1b2-0000-7000-8000-000000000001"
	testOrganizationMemberUUID = "0190a1b2-0000-7000-8000-000000000002"
	testOrganizationActorUUID  = "0190a1b2-0000-7000-8000-0000000000aa"
)

var testOrganizationActor = domain.Actor{UUID: testOrganizationActorUUID, Role: domain.RoleUser}

type organizationsControllerMocks struct {
	service *mocks.OrganizationsServiceMock
	audit   *mocks.AuditServiceMock
	auth    *mocks.AuthMiddlewareMock
	stepUp  *mocks.AuthMiddlewareMock
	admin   *mocks.AuthMiddlewareMock
}

func newTestOrganizationsController() (*controllers.OrganizationsController, organizationsControllerMocks) {
	m := organizationsControllerMocks{
		service: new(mocks.OrganizationsServiceMock),
		audit:   new(mocks.AuditServiceMock),
		auth:    new(mocks.AuthMiddlewareMock),
		stepUp:  new(mocks.AuthMiddlewareMock),
		admin:   new(mocks.AuthMiddlewareMock),
	}
	controller := controllers.NewOrganizationsController(m.service, m.audit, m.auth, m.stepUp, m.admin)
	return controller, m
}

func newOrganizationsRequest(method string, endpoint string, body any, pathValues map[string]string) (*httptest.ResponseRecorder, *http.Request) {
	w, req := getControllerArgs(method, endpoint, body)
	req = req.WithContext(context.WithValue(req.Context(), shared.RequestContextDataKey, &shared.RequestContextData{
		UserUUID: testOrganizationActorUUID,
		UserRole: domain.RoleUser,
	}))
	for name, value := range pathValues {
		req.SetPathValue(name, value)
	}
	return w, req
}

func matchOrganizationAudit(action string, status string, resourceUUID string, changes any) any {
	return mock.MatchedBy(func(d domain.CreateAuditLogDTO) bool {
		return d.Action == action &&
			d.ResourceType == domain.AuditResourceOrganization &&
			d.Status == status &&
			d.ResourceUUID == resourceUUID &&
			d.ActorUUID != nil && *d.ActorUUID == testOrganizationActorUUID &&
			assert.ObjectsAreEqual(changes, d.Changes) &&
			(status == domain.AuditStatusSuccess) == (d.FailureReason == nil)
	})
}

func TestNewOrganizationsController(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		controller, _ := newTestOrganizationsController()

		assert.NotNil(t, controller)
	})
}

func TestOrganizationsController_RegisterRoutes(t *testing.T) {
	t.Run("success - every route is authenticated, the list of all organizations needs the admin role and the deletion a step-up", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.auth.On("Use", mock.Anything).Return(mock.Anything)
		m.stepUp.On("Use", mock.Anything).Return(mock.Anything)
		m.admin.On("Use", mock.Anything).Return(mock.Anything)

		controller.RegisterRoutes(http.NewServeMux())

		m.auth.AssertNumberOfCalls(t, "Use", 9)
		m.stepUp.AssertNumberOfCalls(t, "Use", 1)
		m.admin.AssertNumberOfCalls(t, "Use", 1)
	})
}

func TestOrganizationsController_ListMyOrganizations(t *testing.T) {
	items := []domain.OrganizationMembership{{UUID: testOrganizationUUID, Role: domain.OrganizationRoleOwner}}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		cursor := testOrganizationMemberUUID
		m.service.On("ListForUser", testOrganizationActor, domain.ListOrganizationsDTO{Cursor: &cursor, Limit: 5}).
			Return(&domain.Page[domain.OrganizationMembership]{Items: items, Total: 1}, nil).Once()
		w, req := newOrganizationsRequest("GET", "/users/me/organizations?limit=5&cursor="+cursor, nil, nil)

		controller.ListMyOrganizations(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[[]domain.OrganizationMembership](t, w)
		assert.Equal(t, "organizations.list.success", response.Message)
		assert.Equal(t, items, response.Data)
		require.NotNil(t, response.Meta)
		assert.Equal(t, int64(1), response.Meta.Total)
		assert.Equal(t, 5, response.Meta.Limit)
	})

	t.Run("error - invalid limit", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("GET", "/users/me/organizations?limit=500", nil, nil)

		controller.ListMyOrganizations(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "organizations.list.badRequest", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "ListForUser", mock.Anything, mock.Anything)
	})

	t.Run("error - service failure", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("ListForUser", mock.Anything, mock.Anything).Return(nil, errors.New("boom")).Once()
		w, req := newOrganizationsRequest("GET", "/users/me/organizations", nil, nil)

		controller.ListMyOrganizations(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

func TestOrganizationsController_ListOrganizations(t *testing.T) {
	t.Run("success - defaults", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		items := []domain.Organization{{UUID: testOrganizationUUID}}
		m.service.On("List", domain.ListOrganizationsDTO{Limit: 20}).Return(&domain.Page[domain.Organization]{Items: items, Total: 1}, nil).Once()
		w, req := newOrganizationsRequest("GET", "/organizations", nil, nil)

		controller.ListOrganizations(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[[]domain.Organization](t, w)
		assert.Equal(t, "organizations.list.success", response.Message)
		assert.Equal(t, items, response.Data)
	})

	t.Run("error - invalid limit", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("GET", "/organizations?limit=x", nil, nil)

		controller.ListOrganizations(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "List", mock.Anything)
	})

	t.Run("error - service failure", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("List", mock.Anything).Return(nil, errors.New("boom")).Once()
		w, req := newOrganizationsRequest("GET", "/organizations", nil, nil)

		controller.ListOrganizations(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

func TestOrganizationsController_CreateOrganization(t *testing.T) {
	dto := domain.CreateOrganizationDTO{Name: "Acme"}
	created := &domain.Organization{UUID: testOrganizationUUID, Name: "Acme"}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("Create", testOrganizationActor, dto).Return(created, nil).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationCreate, domain.AuditStatusSuccess, testOrganizationUUID, dto)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations", dto, nil)

		controller.CreateOrganization(w, req)

		assert.Equal(t, http.StatusCreated, w.Code)
		response := decodeBody[domain.Organization](t, w)
		assert.Equal(t, "organizations.create.success", response.Message)
		assert.Equal(t, *created, response.Data)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - name too short", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("POST", "/organizations", domain.CreateOrganizationDTO{Name: "A"}, nil)

		controller.CreateOrganization(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.NotEmpty(t, decodeBody[any](t, w).Details["name"])
		m.service.AssertNotCalled(t, "Create", mock.Anything, mock.Anything)
		m.audit.AssertNotCalled(t, "Log", mock.Anything)
	})

	t.Run("error - service failure is audited", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("Create", testOrganizationActor, dto).Return(nil, errors.New("boom")).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationCreate, domain.AuditStatusFailure, "", dto)).Return(nil).Once()
		w, req := newOrganizationsRequest("POST", "/organizations", dto, nil)

		controller.CreateOrganization(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationsController_GetOrganization(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		found := &domain.Organization{UUID: testOrganizationUUID, Name: "Acme"}
		m.service.On("Get", testOrganizationActor, testOrganizationUUID).Return(found, nil).Once()
		w, req := newOrganizationsRequest("GET", "/organizations/"+testOrganizationUUID, nil, pathValues)

		controller.GetOrganization(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[domain.Organization](t, w)
		assert.Equal(t, "organizations.get.success", response.Message)
		assert.Equal(t, *found, response.Data)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("GET", "/organizations/bad", nil, map[string]string{"organizationUUID": "bad"})

		controller.GetOrganization(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "organizations.invalidUUID", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
	})

	t.Run("error - not found", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("Get", testOrganizationActor, testOrganizationUUID).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()
		w, req := newOrganizationsRequest("GET", "/organizations/"+testOrganizationUUID, nil, pathValues)

		controller.GetOrganization(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

func TestOrganizationsController_UpdateOrganization(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID}
	name := "Renamed"
	dto := domain.UpdateOrganizationDTO{Name: &name}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		updated := &domain.Organization{UUID: testOrganizationUUID, Name: name}
		m.service.On("Update", testOrganizationActor, testOrganizationUUID, dto).Return(updated, nil).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationUpdate, domain.AuditStatusSuccess, testOrganizationUUID, dto)).Return(nil).Once()
		w, req := newOrganizationsRequest("PATCH", "/organizations/"+testOrganizationUUID, dto, pathValues)

		controller.UpdateOrganization(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[domain.Organization](t, w)
		assert.Equal(t, "organizations.update.success", response.Message)
		assert.Equal(t, *updated, response.Data)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("PATCH", "/organizations/bad", dto, map[string]string{"organizationUUID": "bad"})

		controller.UpdateOrganization(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "Update", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - name too long", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		long := string(make([]byte, 101))
		w, req := newOrganizationsRequest("PATCH", "/organizations/"+testOrganizationUUID, domain.UpdateOrganizationDTO{Name: &long}, pathValues)

		controller.UpdateOrganization(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "Update", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - forbidden is audited", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("Update", testOrganizationActor, testOrganizationUUID, dto).Return(nil, domain.NewForbiddenError("organizations.forbidden")).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationUpdate, domain.AuditStatusFailure, testOrganizationUUID, dto)).Return(nil).Once()
		w, req := newOrganizationsRequest("PATCH", "/organizations/"+testOrganizationUUID, dto, pathValues)

		controller.UpdateOrganization(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationsController_DeleteOrganization(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("Delete", testOrganizationActor, testOrganizationUUID).Return(nil).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationDelete, domain.AuditStatusSuccess, testOrganizationUUID, nil)).Return(nil).Once()
		w, req := newOrganizationsRequest("DELETE", "/organizations/"+testOrganizationUUID, nil, pathValues)

		controller.DeleteOrganization(w, req)

		assert.Equal(t, http.StatusNoContent, w.Code)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("DELETE", "/organizations/bad", nil, map[string]string{"organizationUUID": "bad"})

		controller.DeleteOrganization(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "Delete", mock.Anything, mock.Anything)
	})

	t.Run("error - personal organization is audited", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("Delete", testOrganizationActor, testOrganizationUUID).Return(domain.NewConflictError("organizations.personal.delete")).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationDelete, domain.AuditStatusFailure, testOrganizationUUID, nil)).Return(nil).Once()
		w, req := newOrganizationsRequest("DELETE", "/organizations/"+testOrganizationUUID, nil, pathValues)

		controller.DeleteOrganization(w, req)

		assert.Equal(t, http.StatusConflict, w.Code)
		assert.Equal(t, "organizations.personal.delete", decodeBody[any](t, w).Error)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationsController_ListOrganizationMembers(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		items := []domain.OrganizationMemberDetails{{UserUUID: testOrganizationMemberUUID, Email: "member@example.com"}}
		m.service.On("ListMembers", testOrganizationActor, testOrganizationUUID, domain.ListOrganizationMembersDTO{Limit: 20}).
			Return(&domain.Page[domain.OrganizationMemberDetails]{Items: items, Total: 1}, nil).Once()
		w, req := newOrganizationsRequest("GET", "/organizations/"+testOrganizationUUID+"/members", nil, pathValues)

		controller.ListOrganizationMembers(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[[]domain.OrganizationMemberDetails](t, w)
		assert.Equal(t, "organizations.members.list.success", response.Message)
		assert.Equal(t, items, response.Data)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("GET", "/organizations/bad/members", nil, map[string]string{"organizationUUID": "bad"})

		controller.ListOrganizationMembers(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "ListMembers", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - invalid limit", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("GET", "/organizations/"+testOrganizationUUID+"/members?limit=0", nil, pathValues)

		controller.ListOrganizationMembers(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "organizations.members.list.badRequest", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "ListMembers", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - not a member", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("ListMembers", mock.Anything, mock.Anything, mock.Anything).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()
		w, req := newOrganizationsRequest("GET", "/organizations/"+testOrganizationUUID+"/members", nil, pathValues)

		controller.ListOrganizationMembers(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

func TestOrganizationsController_UpdateOrganizationMember(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID, "userUUID": testOrganizationMemberUUID}
	dto := domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleEditor}
	changes := map[string]any{"user_uuid": testOrganizationMemberUUID, "role": domain.OrganizationRoleEditor}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		updated := &domain.OrganizationMember{OrganizationUUID: testOrganizationUUID, UserUUID: testOrganizationMemberUUID, Role: domain.OrganizationRoleEditor}
		m.service.On("UpdateMemberRole", testOrganizationActor, testOrganizationUUID, testOrganizationMemberUUID, dto).Return(updated, nil).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationMemberRoleChange, domain.AuditStatusSuccess, testOrganizationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("PATCH", "/organizations/"+testOrganizationUUID+"/members/"+testOrganizationMemberUUID, dto, pathValues)

		controller.UpdateOrganizationMember(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		response := decodeBody[domain.OrganizationMember](t, w)
		assert.Equal(t, "organizations.members.update.success", response.Message)
		assert.Equal(t, *updated, response.Data)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid organization uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("PATCH", "/organizations/bad/members/x", dto, map[string]string{"organizationUUID": "bad", "userUUID": testOrganizationMemberUUID})

		controller.UpdateOrganizationMember(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "organizations.invalidUUID", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "UpdateMemberRole", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - invalid user uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("PATCH", "/organizations/x/members/bad", dto, map[string]string{"organizationUUID": testOrganizationUUID, "userUUID": "bad"})

		controller.UpdateOrganizationMember(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "users.invalidUserUUID", decodeBody[any](t, w).Error)
		m.service.AssertNotCalled(t, "UpdateMemberRole", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - invalid role", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("PATCH", "/organizations/x/members/y", map[string]string{"role": "admin"}, pathValues)

		controller.UpdateOrganizationMember(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.NotEmpty(t, decodeBody[any](t, w).Details["role"])
		m.service.AssertNotCalled(t, "UpdateMemberRole", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - last owner is audited", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("UpdateMemberRole", testOrganizationActor, testOrganizationUUID, testOrganizationMemberUUID, dto).Return(nil, domain.NewConflictError("organizations.members.lastOwner")).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationMemberRoleChange, domain.AuditStatusFailure, testOrganizationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("PATCH", "/organizations/x/members/y", dto, pathValues)

		controller.UpdateOrganizationMember(w, req)

		assert.Equal(t, http.StatusConflict, w.Code)
		m.audit.AssertExpectations(t)
	})
}

func TestOrganizationsController_RemoveOrganizationMember(t *testing.T) {
	pathValues := map[string]string{"organizationUUID": testOrganizationUUID, "userUUID": testOrganizationMemberUUID}
	changes := map[string]any{"user_uuid": testOrganizationMemberUUID}

	t.Run("success", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("RemoveMember", testOrganizationActor, testOrganizationUUID, testOrganizationMemberUUID).Return(nil).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationMemberRemove, domain.AuditStatusSuccess, testOrganizationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("DELETE", "/organizations/x/members/y", nil, pathValues)

		controller.RemoveOrganizationMember(w, req)

		assert.Equal(t, http.StatusNoContent, w.Code)
		m.audit.AssertExpectations(t)
	})

	t.Run("error - invalid user uuid", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		w, req := newOrganizationsRequest("DELETE", "/organizations/x/members/bad", nil, map[string]string{"organizationUUID": testOrganizationUUID, "userUUID": "bad"})

		controller.RemoveOrganizationMember(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		m.service.AssertNotCalled(t, "RemoveMember", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - forbidden is audited", func(t *testing.T) {
		controller, m := newTestOrganizationsController()
		m.service.On("RemoveMember", testOrganizationActor, testOrganizationUUID, testOrganizationMemberUUID).Return(domain.NewForbiddenError("organizations.forbidden")).Once()
		m.audit.On("Log", matchOrganizationAudit(domain.AuditActionOrganizationMemberRemove, domain.AuditStatusFailure, testOrganizationUUID, changes)).Return(nil).Once()
		w, req := newOrganizationsRequest("DELETE", "/organizations/x/members/y", nil, pathValues)

		controller.RemoveOrganizationMember(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
		m.audit.AssertExpectations(t)
	})
}
