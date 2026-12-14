package middlewares

import (
	"errors"
	"net/http"

	"go-net-http-auth-base/internal/api"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/shared"

	"github.com/google/uuid"
)

// OrganizationHeader selects the active organization of a request to an
// organization-scoped entity route; without it the personal organization is
// used (ADR-018).
const OrganizationHeader = "X-Organization-ID"

type OrganizationMiddleware struct {
	organizations domain.OrganizationsService
}

var _ HandlerMiddleware = (*OrganizationMiddleware)(nil)

func NewOrganizationMiddleware(organizations domain.OrganizationsService) HandlerMiddleware {
	return &OrganizationMiddleware{organizations: organizations}
}

func (m *OrganizationMiddleware) Use(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqCtxData, ok := r.Context().Value(shared.RequestContextDataKey).(*shared.RequestContextData)
		if !ok {
			api.HandleError(r.Context(), w, errors.New("request context data is missing"))
			return
		}

		organizationUUID := r.Header.Get(OrganizationHeader)
		if organizationUUID != "" {
			if _, err := uuid.Parse(organizationUUID); err != nil {
				api.HandleError(r.Context(), w, domain.NewValidationError("organizations.header.invalid", map[string]string{
					OrganizationHeader: "must be an organization UUID",
				}))
				return
			}
		}

		actor := domain.Actor{UUID: reqCtxData.UserUUID, Role: reqCtxData.UserRole}
		access, err := m.organizations.ResolveAccess(r.Context(), actor, organizationUUID)
		if err != nil {
			api.HandleError(r.Context(), w, err)
			return
		}

		next.ServeHTTP(w, r.WithContext(domain.ContextWithOrganizationAccess(r.Context(), *access)))
	}
}
