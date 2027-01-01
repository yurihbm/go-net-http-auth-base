package controllers_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go-net-http-auth-base/docs/openapi"
	"go-net-http-auth-base/internal/api"
	"go-net-http-auth-base/internal/controllers"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	authHeader    = "X-Auth"
	limiterHeader = "X-Limiter"
)

// authMarker stops the request, so the handlers behind it never run.
type authMarker struct{}

func (authMarker) Use(http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(authHeader, "true")
	}
}

type passingLimiterMarker struct{}

func (passingLimiterMarker) Use(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(limiterHeader, "true")
		next(w, r)
	}
}

type openAPIOperation struct {
	OperationID string                `json:"operationId"`
	Security    []map[string][]string `json:"security"`
	Responses   map[string]any        `json:"responses"`
}

type openAPISchema struct {
	Properties map[string]any `json:"properties"`
	Required   []string       `json:"required"`
}

type openAPIDocument struct {
	Info struct {
		Description string `json:"description"`
	} `json:"info"`
	ExternalDocs struct {
		URL string `json:"url"`
	} `json:"externalDocs"`
	Servers []struct {
		URL string `json:"url"`
	} `json:"servers"`
	Paths      map[string]map[string]openAPIOperation `json:"paths"`
	Components struct {
		Schemas         map[string]openAPISchema `json:"schemas"`
		SecuritySchemes map[string]struct {
			Type string `json:"type"`
			In   string `json:"in"`
			Name string `json:"name"`
		} `json:"securitySchemes"`
	} `json:"components"`
}

func loadSpec(t *testing.T) openAPIDocument {
	t.Helper()
	var document openAPIDocument
	require.NoError(t, json.Unmarshal(openapi.Spec, &document))
	return document
}

func markedRouter() *http.ServeMux {
	router := http.NewServeMux()
	auth, limiter, pass := authMarker{}, passingLimiterMarker{}, passthroughMiddleware{}
	for _, controller := range []controllers.Controller{
		controllers.NewAuthController(nil, nil, nil, nil, nil, auth, limiter, false, nil),
		controllers.NewUsersController(nil, nil, nil, nil, nil, auth, pass, pass, limiter, false),
		controllers.NewAuditController(nil, auth, pass),
		controllers.NewFeatureFlagsController(nil, nil, auth, pass, pass),
		controllers.NewOrganizationsController(nil, nil, auth, pass, pass),
		controllers.NewOrganizationInvitationsController(nil, nil, auth),
		controllers.NewHealthController(nil, ""),
	} {
		controller.RegisterRoutes(router)
	}
	return router
}

// probe sends a request to the route of an operation and returns the headers the
// marker middlewares set. Public handlers panic on their nil services.
func probe(t *testing.T, router *http.ServeMux, method, path string) http.Header {
	t.Helper()
	target := regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "x")
	request := httptest.NewRequest(strings.ToUpper(method), target, strings.NewReader(""))
	_, pattern := router.Handler(request)
	require.Equal(t, strings.ToUpper(method)+" "+path, pattern, "documented operation has no route")

	w := httptest.NewRecorder()
	func() {
		defer func() { _ = recover() }()
		router.ServeHTTP(w, request)
	}()
	return w.Header()
}

func TestOpenAPISpec(t *testing.T) {
	document := loadSpec(t)
	router := markedRouter()

	t.Run("success - declares the cookie security schemes", func(t *testing.T) {
		schemes := document.Components.SecuritySchemes
		for key, cookie := range map[string]string{
			"AccessToken":  api.AccessTokenCookieName,
			"RefreshToken": api.RefreshTokenCookieName,
		} {
			assert.Equal(t, "apiKey", schemes[key].Type, key)
			assert.Equal(t, "cookie", schemes[key].In, key)
			assert.Equal(t, cookie, schemes[key].Name, key)
		}
	})

	t.Run("success - operations declare the security and rate limit of their routes", func(t *testing.T) {
		for path, operations := range document.Paths {
			for method, operation := range operations {
				name := method + " " + path
				headers := probe(t, router, method, path)

				var expected []map[string][]string
				switch {
				case headers.Get(authHeader) != "":
					expected = []map[string][]string{{"AccessToken": {}}}
				case path == api.RefreshTokenCookiePath:
					expected = []map[string][]string{{"RefreshToken": {}}}
				}
				assert.Equal(t, expected, operation.Security, name)

				if headers.Get(limiterHeader) != "" {
					assert.Contains(t, operation.Responses, "429", name)
				}
			}
		}
	})

	t.Run("success - operation IDs are present, unique and camelCase", func(t *testing.T) {
		camelCase := regexp.MustCompile(`^[a-z][a-zA-Z0-9]*$`)
		seen := map[string]string{}
		for path, operations := range document.Paths {
			for method, operation := range operations {
				name := method + " " + path
				assert.Regexp(t, camelCase, operation.OperationID, name)
				assert.NotContains(t, seen, operation.OperationID, "%s reuses the ID of %s", name, seen[operation.OperationID])
				seen[operation.OperationID] = name
			}
		}
	})

	t.Run("success - schema names are short", func(t *testing.T) {
		require.NotEmpty(t, document.Components.Schemas)
		for name := range document.Components.Schemas {
			assert.NotContains(t, name, "go-net-http")
			assert.NotContains(t, name, "internal_")
		}
	})

	t.Run("success - only the omittable fields are optional", func(t *testing.T) {
		optional := map[string][]string{
			"api.ResponseMeta":                     {"limit", "next_cursor", "total"},
			"domain.AuditLog":                      {"actor_uuid", "changes", "failure_reason"},
			"domain.CreateFeatureFlagDTO":          {"description", "enabled_globally"},
			"domain.OrganizationInvitation":        {"invited_by_uuid"},
			"domain.UpdateFeatureFlagDTO":          {"description", "enabled_globally"},
			"domain.UpdateOrganizationDTO":         {"name"},
			"domain.UserUpdateDTO":                 {"name"},
			"domain.OrganizationInvitationDetails": {"invited_by_uuid"},
		}
		for name, schema := range document.Components.Schemas {
			expected := optional[name]
			if strings.HasPrefix(name, "api.ResponseBody") {
				expected = []string{"details", "error", "message", "meta"}
			}
			var actual []string
			for property := range schema.Properties {
				if !slices.Contains(schema.Required, property) {
					actual = append(actual, property)
				}
			}
			assert.ElementsMatch(t, expected, actual, name)
		}
	})

	t.Run("success - general information is accurate", func(t *testing.T) {
		assert.NotContains(t, document.Info.Description, "Swagger 2.0")
		assert.NotContains(t, document.Info.Description, "not marked as secured")
		assert.NotEmpty(t, document.ExternalDocs.URL)
		require.Len(t, document.Servers, 1)
		assert.Equal(t, "/", document.Servers[0].URL)
	})
}
