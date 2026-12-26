package factories

import "go-net-http-auth-base/internal/controllers"

func OrganizationInvitationsFactory(deps *Dependencies) controllers.Controller {
	return controllers.NewOrganizationInvitationsController(
		deps.OrganizationInvitationsService,
		deps.AuditService,
		deps.AuthMiddleware,
	)
}
