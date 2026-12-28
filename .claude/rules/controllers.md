---
paths:
  - "internal/controllers/**"
  - "internal/api/**"
---

# Controllers Layer (`internal/controllers/`)

Controllers handle HTTP requests and responses. Key patterns:

- Constructor Pattern: Each controller is initialized with a constructor function (e.g., `NewUsersController`) that accepts dependencies via dependency injection.
- Interface Implementation: Controllers implement the `Controller` interface which requires a `RegisterRoutes(*http.ServeMux)` method.
- Route Registration: Routes are registered using Go 1.22+ HTTP method-specific patterns (e.g., `POST /users`, `GET /users/{uuid}`).
- Update Verb: a route that changes only the fields present in the body is `PATCH /<resources>/{uuid}` with an update DTO of pointer fields; `PUT` is reserved for replacing the whole resource.
- Middleware Integration: Controllers receive middleware instances and apply them using the `Use()` method on protected routes.
- Request Handling:
  - Use `api.DecodeAndValidate[T](r)` to decode (strict JSON parsing, single-object body) and validate DTOs against their `validate` struct tags in one step.
  - Extract path parameters using `r.PathValue("param")`. UUID path parameters go through `pathUUID(r, name, errorKey)` (`path_helpers.go`), which returns the canonical lowercase hyphenated form (so services can compare UUIDs with `==`) or a `400` `ValidationError` when malformed.
  - The list `limit` query parameter goes through `parseLimit` (`query_helpers.go`).
  - Error responses go through `api.HandleError` (wrap the cause with `%w` when the response key must stay generic, as `AuthMiddleware` does). Only responses that are not a JSON error, such as the OAuth failure redirect, call `api.RecordError(ctx, err)` so the log line and span carry the error.
  - Read the caller with `actorFromRequest(r)` and the session with `sessionFromRequest(r)` (`actor_helpers.go`).
- Validation: `internal/api/request.go` wires a single `go-playground/validator` instance used by `DecodeAndValidate`. Decode or validation failures return a `domain.ValidationError` with per-field `details`, mapped to `400` by `internal/api/errors.go`. DTOs declare rules via `validate:"..."` tags (e.g., `validate:"required,email"`) in `internal/domain/*.go`.
- Response Handling:
  - Use `api.WriteJSONResponse()` helper for consistent JSON responses (format defined in `internal/api/response.go`).
  - Include appropriate HTTP status codes (201 for creation, 204 for deletion, etc.).
  - Use message keys (e.g., `"users.create.success"`) for i18n support.
  - Return error details in the `Error` field of the response body.
- Error Handling: Map service errors to appropriate HTTP status codes (400 for bad request, 404 for not found, 500 for internal errors).
- Thin Handlers: Decode input, call one service method, then handle the HTTP concerns (cookies, redirect, audit log).
- API Docs: Every handler carries swaggo/swag annotations (v2, OpenAPI 3.1, general info in `cmd/api/main.go`). Run `make openapi-gen` after changing them: it regenerates `docs/openapi/` (committed), and CI fails on drift. `make openapi-gen` renames the `swagger.json`/`.yaml` that swag writes to `openapi.*`; `docs/openapi/embed.go` (hand-written) embeds `openapi.json`, which `DocsController` serves at `/docs/openapi.json` (ADR-020). `DocsController` serves the Scalar API reference in every environment: `/docs/` (exact) is a public login gate (embedded static page that checks `GET /users/me`, refreshes once, or signs in via `POST /auth/login`, then goes to `/docs/index.html`), and everything else under `/docs/` (`index.html`, `scalar.js`, `docs.js`, `docs.css`, `doc.json`) is behind the auth and admin role middlewares. Auth is cookie-only: the spec declares the `AccessToken` and `RefreshToken` cookie schemes, and `internal/controllers/openapi_spec_test.go` checks each operation against its route (`@ID` unique camelCase, `@Security`, 429 behind the credential limiter, optional fields). A new controller must be added to `markedRouter` there. "Test Request" works because the browser sends the `access_token` cookie. The header Logout button and a successful `POST /auth/logout` sent from the reference (`customFetch` in `docs.js`) return to the gate. The assets are same-origin only: the bundle is vendored in `assets/scalar/` (pinning and upgrade steps in its `README.md`), and the CSP forbids inline scripts and other origins (ADR-015), so put page scripts and styles in `docs.js`/`docs.css`.

Example Structure:

```go
type UsersController struct {
    userService          domain.UsersService
    emailChangeService   domain.EmailChangeService
    pendingSignupService domain.PendingSignupService
    passwordService      domain.PasswordService
    auditService         domain.AuditService
    authMiddleware       middlewares.HandlerMiddleware
    stepUpMiddleware     middlewares.HandlerMiddleware
    credentialsLimiter   middlewares.HandlerMiddleware
    isSecureCookie       bool
}

var _ Controller = (*UsersController)(nil)

func NewUsersController(
    service domain.UsersService,
    emailChangeService domain.EmailChangeService,
    pendingSignupService domain.PendingSignupService,
    passwordService domain.PasswordService,
    auditService domain.AuditService,
    authMiddleware middlewares.HandlerMiddleware,
    stepUpMiddleware middlewares.HandlerMiddleware,
    credentialsLimiter middlewares.HandlerMiddleware,
    isSecureCookie bool,
) *UsersController {
    return &UsersController{
        userService:          service,
        emailChangeService:   emailChangeService,
        pendingSignupService: pendingSignupService,
        passwordService:      passwordService,
        auditService:         auditService,
        authMiddleware:       authMiddleware,
        stepUpMiddleware:     stepUpMiddleware,
        credentialsLimiter:   credentialsLimiter,
        isSecureCookie:       isSecureCookie,
    }
}

func (c *UsersController) RegisterRoutes(router *http.ServeMux) {
    router.HandleFunc("POST /users", c.credentialsLimiter.Use(c.CreateUser))
    router.HandleFunc("GET /users/me", c.authMiddleware.Use(c.GetMe))
}

// factories/users_factory.go
func UsersFactory(deps *Dependencies, cfg *config.Config, credentialsLimiter middlewares.HandlerMiddleware) controllers.Controller {
    return controllers.NewUsersController(
        deps.UsersService,
        deps.EmailChangeService,
        deps.PendingSignupService,
        deps.PasswordService,
        deps.AuditService,
        deps.AuthMiddleware,
        deps.StepUpMiddleware,
        credentialsLimiter,
        !cfg.IsDevelopment(),
    )
}
```
