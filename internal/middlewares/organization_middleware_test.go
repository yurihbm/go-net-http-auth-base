package middlewares_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/middlewares"
	"go-net-http-auth-base/internal/mocks"
	"go-net-http-auth-base/internal/shared"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const organizationHeaderUUID = "0190a1b2-0000-7000-8000-000000000001"

func TestNewOrganizationMiddleware(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		assert.NotNil(t, middlewares.NewOrganizationMiddleware(new(mocks.OrganizationsServiceMock)))
	})
}

func TestOrganizationMiddleware_Use(t *testing.T) {
	actor := domain.Actor{UUID: "user-uuid", Role: domain.RoleUser}

	serve := func(service *mocks.OrganizationsServiceMock, header string, withData bool) (*httptest.ResponseRecorder, *domain.OrganizationAccess) {
		req := httptest.NewRequest("GET", "/", nil)
		if header != "" {
			req.Header.Set(middlewares.OrganizationHeader, header)
		}
		if withData {
			data := &shared.RequestContextData{UserUUID: actor.UUID, UserRole: actor.Role}
			req = req.WithContext(context.WithValue(req.Context(), shared.RequestContextDataKey, data))
		}

		var seen *domain.OrganizationAccess
		rr := httptest.NewRecorder()
		middlewares.NewOrganizationMiddleware(service).Use(func(w http.ResponseWriter, r *http.Request) {
			if access, ok := domain.OrganizationAccessFromContext(r.Context()); ok {
				seen = &access
			}
			w.WriteHeader(http.StatusOK)
		}).ServeHTTP(rr, req)
		return rr, seen
	}

	t.Run("success - no header selects the personal organization", func(t *testing.T) {
		service := new(mocks.OrganizationsServiceMock)
		access := &domain.OrganizationAccess{OrganizationUUID: "personal-uuid", Role: domain.OrganizationRoleOwner}
		service.On("ResolveAccess", actor, "").Return(access, nil).Once()

		rr, seen := serve(service, "", true)

		assert.Equal(t, http.StatusOK, rr.Code)
		require.NotNil(t, seen)
		assert.Equal(t, *access, *seen)
	})

	t.Run("success - header selects the organization", func(t *testing.T) {
		service := new(mocks.OrganizationsServiceMock)
		access := &domain.OrganizationAccess{OrganizationUUID: organizationHeaderUUID, Role: domain.OrganizationRoleViewer}
		service.On("ResolveAccess", actor, organizationHeaderUUID).Return(access, nil).Once()

		rr, seen := serve(service, organizationHeaderUUID, true)

		assert.Equal(t, http.StatusOK, rr.Code)
		require.NotNil(t, seen)
		assert.Equal(t, *access, *seen)
	})

	t.Run("error - invalid header", func(t *testing.T) {
		service := new(mocks.OrganizationsServiceMock)

		rr, seen := serve(service, "not-a-uuid", true)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Contains(t, rr.Body.String(), "organizations.header.invalid")
		assert.Nil(t, seen)
		service.AssertNotCalled(t, "ResolveAccess", mock.Anything, mock.Anything)
	})

	t.Run("error - not a member", func(t *testing.T) {
		service := new(mocks.OrganizationsServiceMock)
		service.On("ResolveAccess", actor, organizationHeaderUUID).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()

		rr, seen := serve(service, organizationHeaderUUID, true)

		assert.Equal(t, http.StatusNotFound, rr.Code)
		assert.Contains(t, rr.Body.String(), "organizations.notFound")
		assert.Nil(t, seen)
	})

	t.Run("error - service failure", func(t *testing.T) {
		service := new(mocks.OrganizationsServiceMock)
		service.On("ResolveAccess", actor, "").Return(nil, errors.New("boom")).Once()

		rr, seen := serve(service, "", true)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Nil(t, seen)
	})

	t.Run("error - missing request context data", func(t *testing.T) {
		service := new(mocks.OrganizationsServiceMock)

		rr, seen := serve(service, "", false)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Nil(t, seen)
	})
}
