package controllers

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"log/slog"
	"net/http"

	"go-net-http-auth-base/docs/swagger"
	"go-net-http-auth-base/internal/middlewares"
)

//go:embed assets/swagger_login.html
var swaggerLoginPage []byte

//go:embed assets/scalar/index.html
var scalarPage []byte

//go:embed assets/scalar/standalone.js
var scalarBundle []byte

//go:embed assets/scalar/docs.js
var scalarScript []byte

//go:embed assets/scalar/docs.css
var scalarStyle []byte

// The login page is static, so its inline script and style are allowed by hash.
var loginCSP = "default-src 'none'; script-src " + inlineHash(swaggerLoginPage, "script") +
	"; style-src " + inlineHash(swaggerLoginPage, "style") +
	"; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

const scalarThemeHash = "'sha256-UJ/OXwmK0FRaUNx6TP7A2UmJa/yW+fshl/tMF+bkz/I='"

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

	protected := func(pattern string, handler http.HandlerFunc) {
		router.HandleFunc(pattern, c.authMiddleware.Use(c.adminRoleMiddleware.Use(handler)))
	}
	protected("GET /swagger/index.html", c.reference)
	protected("GET /swagger/doc.json", asset("application/json; charset=utf-8", swagger.Spec))
	protected("GET /swagger/scalar.js", asset("text/javascript; charset=utf-8", scalarBundle))
	protected("GET /swagger/docs.js", asset("text/javascript; charset=utf-8", scalarScript))
	protected("GET /swagger/docs.css", asset("text/css; charset=utf-8", scalarStyle))
}

func (c *DocsController) LoginGate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", loginCSP)
	asset("text/html; charset=utf-8", swaggerLoginPage)(w, r)
}

// Scalar puts the nonce it reads from the page on the style elements it injects,
// except the theme one, which is allowed by its hash (it changes with the bundle).
// It also sets style attributes, which can carry neither.
func (c *DocsController) reference(w http.ResponseWriter, r *http.Request) {
	nonce := rand.Text()
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self'; style-src 'self' 'nonce-"+nonce+"' "+scalarThemeHash+"; style-src-attr 'unsafe-inline'; "+
			"img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	page := bytes.Replace(scalarPage, []byte("{{csp-nonce}}"), []byte(nonce), 1)
	asset("text/html; charset=utf-8", page)(w, r)
}

func asset(contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		if _, err := w.Write(body); err != nil {
			slog.ErrorContext(r.Context(), "docs write failed", "path", r.URL.Path, "error", err)
		}
	}
}

func inlineHash(page []byte, tag string) string {
	_, rest, _ := bytes.Cut(page, []byte("<"+tag+">"))
	content, _, _ := bytes.Cut(rest, []byte("</"+tag+">"))
	sum := sha256.Sum256(content)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
