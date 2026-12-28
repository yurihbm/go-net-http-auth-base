package controllers_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"go-net-http-auth-base/internal/controllers"
	"go-net-http-auth-base/internal/mocks"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type rejectingMiddleware struct {
	status int
}

func (m rejectingMiddleware) Use(_ http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(m.status)
	}
}

func TestDocsController_RegisterRoutes(t *testing.T) {
	t.Run("success - serves the OpenAPI 3.1 spec when the middlewares pass", func(t *testing.T) {
		router := http.NewServeMux()
		authMiddleware := new(mocks.AuthMiddlewareMock)
		adminRoleMiddleware := new(mocks.AuthMiddlewareMock)
		authMiddleware.On("Use", mock.Anything).Return(mock.Anything)
		adminRoleMiddleware.On("Use", mock.Anything).Return(mock.Anything)
		controllers.NewDocsController(authMiddleware, adminRoleMiddleware).RegisterRoutes(router)

		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/docs/openapi.json", nil))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Header().Get("Content-Type"), "application/json")
		var spec struct {
			OpenAPI string         `json:"openapi"`
			Paths   map[string]any `json:"paths"`
		}
		assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &spec))
		assert.True(t, strings.HasPrefix(spec.OpenAPI, "3.1."))
		assert.Contains(t, spec.Paths, "/auth/login")
		authMiddleware.AssertNumberOfCalls(t, "Use", 5)
		adminRoleMiddleware.AssertNumberOfCalls(t, "Use", 5)
	})

	newRouter := func() *http.ServeMux {
		router := http.NewServeMux()
		controllers.NewDocsController(passthroughMiddleware{}, passthroughMiddleware{}).RegisterRoutes(router)
		return router
	}
	get := func(router *http.ServeMux, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	nonceOf := func(w *httptest.ResponseRecorder) string {
		match := regexp.MustCompile(`property="csp-nonce" content="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if match == nil {
			return ""
		}
		return match[1]
	}

	t.Run("success - serves the Scalar reference with same-origin assets only", func(t *testing.T) {
		w := get(newRouter(), "/docs/index.html")

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
		assert.Contains(t, w.Body.String(), `<script src="scalar.js"></script>`)
		assert.Contains(t, w.Body.String(), `<script src="docs.js"></script>`)
		assert.Contains(t, w.Body.String(), `id="logout"`)
		assert.NotContains(t, w.Body.String(), "://")
		assert.NotContains(t, w.Body.String(), "<script>")
	})

	t.Run("success - allows only same-origin scripts and known style elements", func(t *testing.T) {
		router := newRouter()
		w := get(router, "/docs/index.html")

		nonce := nonceOf(w)
		require.NotEmpty(t, nonce)
		assert.Equal(t,
			"default-src 'none'; script-src 'self'; "+
				"style-src 'self' 'nonce-"+nonce+"' 'sha256-UJ/OXwmK0FRaUNx6TP7A2UmJa/yW+fshl/tMF+bkz/I='; style-src-attr 'unsafe-inline'; "+
				"img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
			w.Header().Get("Content-Security-Policy"))
		assert.NotEqual(t, nonce, nonceOf(get(router, "/docs/index.html")))
	})

	assets := []struct{ path, contentType, contains string }{
		{"/docs/scalar.js", "text/javascript; charset=utf-8", "createApiReference"},
		{"/docs/docs.js", "text/javascript; charset=utf-8", "/auth/logout"},
		{"/docs/docs.css", "text/css; charset=utf-8", "--scalar-custom-header-height"},
	}

	t.Run("success - serves the embedded assets", func(t *testing.T) {
		router := newRouter()

		for _, asset := range assets {
			w := get(router, asset.path)

			assert.Equal(t, http.StatusOK, w.Code, asset.path)
			assert.Equal(t, asset.contentType, w.Header().Get("Content-Type"), asset.path)
			assert.Contains(t, w.Body.String(), asset.contains, asset.path)
		}
	})

	t.Run("success - points the reference at the spec and back to the login gate", func(t *testing.T) {
		router := newRouter()
		script := get(router, "/docs/docs.js").Body.String()

		assert.Contains(t, script, "url: 'openapi.json'")
		assert.Contains(t, script, "location.replace('/docs/')")
		assert.Contains(t, get(router, "/docs/").Body.String(), "location.replace('/docs/index.html')")
	})

	t.Run("success - disables every Scalar feature that reaches outside", func(t *testing.T) {
		script := get(newRouter(), "/docs/docs.js").Body.String()

		for _, setting := range []string{
			"telemetry: false",
			"showDeveloperTools: 'never'",
			"agent: { disabled: true }",
			"mcp: { disabled: true }",
			"hideOpenInAiLinks: true",
			"hideClientButton: true",
			"proxyUrl: ''",
		} {
			assert.Contains(t, script, setting)
		}
	})

	t.Run("error - the reference and its assets stay behind the middlewares", func(t *testing.T) {
		router := http.NewServeMux()
		controllers.NewDocsController(rejectingMiddleware{http.StatusUnauthorized}, rejectingMiddleware{http.StatusForbidden}).RegisterRoutes(router)

		paths := []string{"/docs/index.html"}
		for _, asset := range assets {
			paths = append(paths, asset.path)
		}
		for _, path := range paths {
			assert.Equal(t, http.StatusUnauthorized, get(router, path).Code, path)
		}
	})

	t.Run("error - rejected when the auth middleware rejects", func(t *testing.T) {
		router := http.NewServeMux()
		adminRoleMiddleware := new(mocks.AuthMiddlewareMock)
		adminRoleMiddleware.On("Use", mock.Anything).Return(mock.Anything)
		controllers.NewDocsController(rejectingMiddleware{http.StatusUnauthorized}, adminRoleMiddleware).RegisterRoutes(router)

		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/docs/openapi.json", nil))

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.NotContains(t, w.Body.String(), `"openapi"`)
	})

	t.Run("error - rejected when the role middleware rejects", func(t *testing.T) {
		router := http.NewServeMux()
		authMiddleware := new(mocks.AuthMiddlewareMock)
		authMiddleware.On("Use", mock.Anything).Return(mock.Anything)
		controllers.NewDocsController(authMiddleware, rejectingMiddleware{http.StatusForbidden}).RegisterRoutes(router)

		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/docs/openapi.json", nil))

		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.NotContains(t, w.Body.String(), `"openapi"`)
	})

	t.Run("success - serves the public login gate without the middlewares", func(t *testing.T) {
		router := http.NewServeMux()
		controllers.NewDocsController(rejectingMiddleware{http.StatusUnauthorized}, rejectingMiddleware{http.StatusForbidden}).RegisterRoutes(router)

		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/docs/", nil))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
		assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
		body := w.Body.String()
		hashOf := func(tag string) string {
			_, rest, _ := strings.Cut(body, "<"+tag+">")
			content, _, _ := strings.Cut(rest, "</"+tag+">")
			sum := sha256.Sum256([]byte(content))
			return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		}
		assert.Equal(t,
			"default-src 'none'; script-src "+hashOf("script")+"; style-src "+hashOf("style")+"; "+
				"img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
			w.Header().Get("Content-Security-Policy"))
		assert.Contains(t, body, "/auth/login")
	})
}

type passthroughMiddleware struct{}

func (passthroughMiddleware) Use(next http.HandlerFunc) http.HandlerFunc {
	return next
}

const limiterMarkerHeader = "X-Credentials-Limiter"

type limiterMarker struct{}

func (limiterMarker) Use(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(limiterMarkerHeader, "true")
		w.WriteHeader(http.StatusTeapot)
	}
}
