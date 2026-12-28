package controllers

import (
	_ "embed"
	"log/slog"
	"net/http"

	"go-net-http-auth-base/docs/swagger"
	"go-net-http-auth-base/internal/middlewares"

	httpSwagger "github.com/swaggo/http-swagger/v2"
)

const swaggerCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'"

//go:embed assets/swagger_login.html
var swaggerLoginPage []byte

//go:embed assets/swagger_ui_logout.js
var swaggerLogoutScript string

//go:embed assets/swagger_ui_response_interceptor.js
var swaggerResponseInterceptor string

type DocsController struct {
	authMiddleware      middlewares.HandlerMiddleware
	adminRoleMiddleware middlewares.HandlerMiddleware
}

var _ Controller = (*DocsController)(nil)

func NewDocsController(
	authMiddleware middlewares.HandlerMiddleware,
	adminRoleMiddleware middlewares.HandlerMiddleware,
) *DocsController {
	return &DocsController{
		authMiddleware:      authMiddleware,
		adminRoleMiddleware: adminRoleMiddleware,
	}
}

func (c *DocsController) RegisterRoutes(router *http.ServeMux) {
	router.HandleFunc("GET /swagger/{$}", c.LoginGate)
	router.HandleFunc("GET /swagger/", c.authMiddleware.Use(c.adminRoleMiddleware.Use(c.swaggerUI())))
}

func (c *DocsController) LoginGate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", swaggerCSP)
	if _, err := w.Write(swaggerLoginPage); err != nil {
		slog.ErrorContext(r.Context(), "LoginGate write failed", "error", err)
	}
}

func (c *DocsController) swaggerUI() http.HandlerFunc {
	ui := httpSwagger.Handler(
		httpSwagger.AfterScript(swaggerLogoutScript),
		httpSwagger.UIConfig(map[string]string{"responseInterceptor": swaggerResponseInterceptor}),
	)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", swaggerCSP)
		// http-swagger only reads specs from swag v1's registry (ADR-020).
		if r.URL.Path == "/swagger/doc.json" {
			c.spec(w, r)
			return
		}
		ui(w, r)
	}
}

func (c *DocsController) spec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if _, err := w.Write(swagger.Spec); err != nil {
		slog.ErrorContext(r.Context(), "spec write failed", "error", err)
	}
}
