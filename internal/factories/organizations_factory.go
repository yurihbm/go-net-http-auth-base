package factories

import "go-net-http-auth-base/internal/controllers"

func OrganizationsFactory(deps *Dependencies) controllers.Controller {
	return controllers.NewOrganizationsController(
		deps.OrganizationsService,
		deps.AuditService,
		deps.AuthMiddleware,
		deps.StepUpMiddleware,
		deps.AdminRoleMiddleware,
	)
}
