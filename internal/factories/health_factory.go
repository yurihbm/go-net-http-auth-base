package factories

import (
	"go-net-http-auth-base/internal/controllers"
)

func HealthFactory(deps *Dependencies, commit string) controllers.Controller {
	return controllers.NewHealthController(deps.Pool, commit)
}
