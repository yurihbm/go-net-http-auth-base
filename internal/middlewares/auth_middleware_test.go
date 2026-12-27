package middlewares_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-net-http-auth-base/internal/api"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/middlewares"
	"go-net-http-auth-base/internal/mocks"
	"go-net-http-auth-base/internal/shared"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func getTestAuthMiddleware() (middlewares.HandlerMiddleware, *mocks.TokenVerifierMock) {
	serviceMock := new(mocks.TokenVerifierMock)
	middleware := middlewares.NewAuthMiddleware(serviceMock)

	return middleware, serviceMock
}

func TestNewAuthMiddleware(t *testing.T) {
	t.Run("should create new auth middleware", func(t *testing.T) {
		serviceMock := new(mocks.TokenVerifierMock)
		middleware := middlewares.NewAuthMiddleware(serviceMock)

		assert.NotNil(t, middleware)
	})
}

func TestAuthMiddleware_Use(t *testing.T) {
	t.Run("success - valid token", func(t *testing.T) {
		middleware, serviceMock := getTestAuthMiddleware()
		userUUID := "test-user-uuid"
		token := "valid-token"

		serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
			Token:    token,
			Audience: domain.TokenAudienceAccess,
		}).Return(&domain.VerifiedTokenData{
			Subject:   userUUID,
			SessionID: "test-session-uuid",
			Role:      domain.RoleAdmin,
		}, nil)

		reqContextData := &shared.RequestContextData{}

		// Create a test handler that will be wrapped by the middleware
		handlerCalled := false
		var actor domain.Actor
		var hasActor bool
		nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
			actor, hasActor = domain.ActorFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		})

		// Wrap the handler with middleware
		wrappedHandler := middleware.Use(nextHandler)

		// Create request with access_token cookie
		req := httptest.NewRequest("GET", "/test", nil)
		req.AddCookie(&http.Cookie{
			Name:  "access_token",
			Value: token,
		})
		ctx := context.WithValue(req.Context(), shared.RequestContextDataKey, reqContextData)
		req = req.WithContext(ctx)
		w := httptest.NewRecorder()

		// Execute the handler
		wrappedHandler.ServeHTTP(w, req)

		assert.True(t, handlerCalled)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.True(t, hasActor)
		assert.Equal(t, domain.Actor{UUID: userUUID, Role: domain.RoleAdmin}, actor)
		// Verify that the user UUID was added to the shared request context data
		assert.Equal(t, userUUID, reqContextData.UserUUID)
		assert.Equal(t, domain.RoleAdmin, reqContextData.UserRole)
		assert.Equal(t, "test-session-uuid", reqContextData.SessionUUID)
		serviceMock.AssertCalled(t, "VerifyToken", domain.VerifyTokenDTO{
			Token:    token,
			Audience: domain.TokenAudienceAccess,
		})
	})

	t.Run("unauthorized - missing access token cookie", func(t *testing.T) {
		middleware, serviceMock := getTestAuthMiddleware()

		handlerCalled := false
		nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
		})

		wrappedHandler := middleware.Use(nextHandler)

		req := httptest.NewRequest("GET", "/test", nil)
		// No cookie set
		w := httptest.NewRecorder()

		wrappedHandler.ServeHTTP(w, req)

		assert.False(t, handlerCalled)
		assert.Equal(t, http.StatusUnauthorized, w.Code)

		var response api.ResponseBody[any]
		err := json.Unmarshal(w.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "auth.unauthorized", response.Error)
		assert.Empty(t, response.Message)
		serviceMock.AssertNotCalled(t, "VerifyToken", mock.Anything)
	})

	t.Run("unauthorized - token verification fails", func(t *testing.T) {
		middleware, serviceMock := getTestAuthMiddleware()
		token := "invalid-token"
		errTokenExpired := errors.New("token expired")

		serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
			Token:    token,
			Audience: domain.TokenAudienceAccess,
		}).Return(nil, errTokenExpired)

		handlerCalled := false
		nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
		})

		wrappedHandler := middleware.Use(nextHandler)

		req := httptest.NewRequest("GET", "/test", nil)
		req.AddCookie(&http.Cookie{
			Name:  "access_token",
			Value: token,
		})
		w := httptest.NewRecorder()

		wrappedHandler.ServeHTTP(w, req)

		assert.False(t, handlerCalled)
		assert.Equal(t, http.StatusUnauthorized, w.Code)

		var response api.ResponseBody[any]
		err := json.Unmarshal(w.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "auth.unauthorized", response.Error)
		assert.Empty(t, response.Message)
		serviceMock.AssertCalled(t, "VerifyToken", domain.VerifyTokenDTO{
			Token:    token,
			Audience: domain.TokenAudienceAccess,
		})
	})

	t.Run("unauthorized - empty token after Bearer prefix", func(t *testing.T) {
		middleware, serviceMock := getTestAuthMiddleware()

		// Mock the VerifyToken call with empty string to return error
		serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
			Token:    "",
			Audience: domain.TokenAudienceAccess,
		}).Return(nil, errors.New("invalid token"))

		handlerCalled := false
		nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalled = true
		})

		wrappedHandler := middleware.Use(nextHandler)

		req := httptest.NewRequest("GET", "/test", nil)
		req.AddCookie(&http.Cookie{
			Name:  "access_token",
			Value: "",
		})
		w := httptest.NewRecorder()

		wrappedHandler.ServeHTTP(w, req)

		assert.False(t, handlerCalled)
		assert.Equal(t, http.StatusUnauthorized, w.Code)

		var response api.ResponseBody[any]
		err := json.Unmarshal(w.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "auth.unauthorized", response.Error)
		assert.Empty(t, response.Message)
		// VerifyToken should still be called with empty string
		serviceMock.AssertCalled(t, "VerifyToken", domain.VerifyTokenDTO{
			Token:    "",
			Audience: domain.TokenAudienceAccess,
		})
	})

	t.Run("success - multiple requests with different tokens", func(t *testing.T) {
		middleware, serviceMock := getTestAuthMiddleware()

		token1 := "token-1"
		userUUID1 := "user-uuid-1"
		token2 := "token-2"
		userUUID2 := "user-uuid-2"

		serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
			Token:    token1,
			Audience: domain.TokenAudienceAccess,
		}).Return(&domain.VerifiedTokenData{
			Subject: userUUID1,
		}, nil).Once()
		serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
			Token:    token2,
			Audience: domain.TokenAudienceAccess,
		}).Return(&domain.VerifiedTokenData{
			Subject: userUUID2,
		}, nil).Once()

		nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})

		wrappedHandler := middleware.Use(nextHandler)

		// First request
		req1 := httptest.NewRequest("GET", "/test", nil)
		req1.AddCookie(&http.Cookie{
			Name:  "access_token",
			Value: token1,
		})
		w1 := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(w1, req1)
		assert.Equal(t, http.StatusOK, w1.Code)

		// Second request
		req2 := httptest.NewRequest("GET", "/test", nil)
		req2.AddCookie(&http.Cookie{
			Name:  "access_token",
			Value: token2,
		})
		w2 := httptest.NewRecorder()
		wrappedHandler.ServeHTTP(w2, req2)
		assert.Equal(t, http.StatusOK, w2.Code)

		serviceMock.AssertNumberOfCalls(t, "VerifyToken", 2)
	})

	t.Run("success - updates logger data when present", func(t *testing.T) {
		middleware, serviceMock := getTestAuthMiddleware()
		userUUID := "test-user-uuid"
		token := "valid-token"

		serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
			Token:    token,
			Audience: domain.TokenAudienceAccess,
		}).Return(&domain.VerifiedTokenData{
			Subject: userUUID,
		}, nil)

		// Create logger data
		reqContextData := &shared.RequestContextData{}

		nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})

		wrappedHandler := middleware.Use(nextHandler)

		req := httptest.NewRequest("GET", "/test", nil)
		req.AddCookie(&http.Cookie{
			Name:  "access_token",
			Value: token,
		})

		// Inject logger data into context
		ctx := context.WithValue(req.Context(), shared.RequestContextDataKey, reqContextData)
		req = req.WithContext(ctx)

		w := httptest.NewRecorder()

		wrappedHandler.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, userUUID, reqContextData.UserUUID)
		serviceMock.AssertCalled(t, "VerifyToken", domain.VerifyTokenDTO{
			Token:    token,
			Audience: domain.TokenAudienceAccess,
		})
	})

	t.Run("success - records the error in the request context", func(t *testing.T) {
		serve := func(middleware middlewares.HandlerMiddleware, req *http.Request) (*shared.RequestContextData, int) {
			data := &shared.RequestContextData{}
			req = req.WithContext(context.WithValue(req.Context(), shared.RequestContextDataKey, data))
			w := httptest.NewRecorder()
			middleware.Use(func(http.ResponseWriter, *http.Request) {}).ServeHTTP(w, req)
			return data, w.Code
		}

		t.Run("error - missing cookie is recorded", func(t *testing.T) {
			middleware, _ := getTestAuthMiddleware()

			data, code := serve(middleware, httptest.NewRequest("GET", "/test", nil))

			assert.Equal(t, http.StatusUnauthorized, code)
			var unauthorizedErr *domain.UnauthorizedError
			assert.ErrorAs(t, data.Error, &unauthorizedErr)
			assert.ErrorIs(t, data.Error, http.ErrNoCookie)
		})

		t.Run("error - token verification failure is recorded", func(t *testing.T) {
			middleware, serviceMock := getTestAuthMiddleware()
			errTokenExpired := errors.New("token expired")
			serviceMock.On("VerifyToken", domain.VerifyTokenDTO{
				Token:    "invalid-token",
				Audience: domain.TokenAudienceAccess,
			}).Return(nil, errTokenExpired)
			req := httptest.NewRequest("GET", "/test", nil)
			req.AddCookie(&http.Cookie{Name: "access_token", Value: "invalid-token"})

			data, code := serve(middleware, req)

			assert.Equal(t, http.StatusUnauthorized, code)
			var unauthorizedErr *domain.UnauthorizedError
			assert.ErrorAs(t, data.Error, &unauthorizedErr)
			assert.ErrorIs(t, data.Error, errTokenExpired)
		})
	})
}
