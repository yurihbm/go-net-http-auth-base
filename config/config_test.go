package config_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-net-http-auth-base/config"
)

const validJWTSecret = "test-secret-with-at-least-32-characters"

func TestLoad(t *testing.T) {
	t.Run("returns error when DATABASE_URL is missing", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "DATABASE_URL")
		assert.Nil(t, cfg)
	})

	t.Run("returns error when JWT_SECRET is missing", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "")
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "JWT_SECRET")
		assert.Nil(t, cfg)
	})

	t.Run("returns error when JWT_SECRET is shorter than the minimum length", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "short-secret")
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "JWT_SECRET")
		assert.Contains(t, err.Error(), "32")
		assert.Nil(t, cfg)
	})

	t.Run("returns error in production when OAUTH_CALLBACK_ALLOW_LIST is empty", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "production")
		t.Setenv("OAUTH_CALLBACK_ALLOW_LIST", "")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "OAUTH_CALLBACK_ALLOW_LIST")
		assert.Nil(t, cfg)
	})

	productionEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "production")
		t.Setenv("API_URL", "https://api.example.com")
		t.Setenv("OAUTH_CALLBACK_ALLOW_LIST", "https://app.example.com/cb")
		t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com")
		t.Setenv("RESEND_API_KEY", "re_key")
		t.Setenv("EMAIL_FROM", "no-reply@example.com")
		t.Setenv("EMAIL_CHANGE_REVERT_URL", "https://app.example.com/revert-email-change")
		t.Setenv("EMAIL_OAUTH_LINK_REVERT_URL", "https://app.example.com/revert-oauth-link")
	}

	t.Run("success - accepts a valid production configuration", func(t *testing.T) {
		productionEnv(t)

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.True(t, cfg.IsProduction())
	})

	t.Run("success - production with organizations reads ORGANIZATION_INVITATION_URL", func(t *testing.T) {
		productionEnv(t)
		t.Setenv("ORGANIZATIONS_ENABLED", "true")
		t.Setenv("ORGANIZATION_INVITATION_URL", "https://app.example.com/invitations")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, "https://app.example.com/invitations", cfg.Email.OrganizationInvitationURL)
	})

	t.Run("error - production with organizations requires ORGANIZATION_INVITATION_URL", func(t *testing.T) {
		productionEnv(t)
		t.Setenv("ORGANIZATIONS_ENABLED", "true")
		t.Setenv("ORGANIZATION_INVITATION_URL", "")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "ORGANIZATION_INVITATION_URL")
		assert.Nil(t, cfg)
	})

	t.Run("error - production requires an absolute https URL in ORGANIZATION_INVITATION_URL", func(t *testing.T) {
		productionEnv(t)
		t.Setenv("ORGANIZATIONS_ENABLED", "true")
		t.Setenv("ORGANIZATION_INVITATION_URL", "http://app.example.com/invitations")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "ORGANIZATION_INVITATION_URL")
		assert.Nil(t, cfg)
	})

	t.Run("success - development with organizations allows no ORGANIZATION_INVITATION_URL", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("ORGANIZATIONS_ENABLED", "true")
		t.Setenv("ORGANIZATION_INVITATION_URL", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Empty(t, cfg.Email.OrganizationInvitationURL)
	})

	t.Run("error - production rejects a wildcard in CORS_ALLOWED_ORIGINS", func(t *testing.T) {
		productionEnv(t)
		t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com, *")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "CORS_ALLOWED_ORIGINS")
		assert.Nil(t, cfg)
	})

	t.Run("success - development allows a wildcard in CORS_ALLOWED_ORIGINS", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("CORS_ALLOWED_ORIGINS", "*")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, []string{"*"}, cfg.CORS.AllowedOrigins)
	})

	httpsVars := []struct{ name, value string }{
		{"API_URL", "https://api.example.com"},
		{"EMAIL_CHANGE_REVERT_URL", "https://app.example.com/revert-email-change"},
		{"EMAIL_OAUTH_LINK_REVERT_URL", "https://app.example.com/revert-oauth-link"},
		{"OAUTH_CALLBACK_ALLOW_LIST", "https://app.example.com/cb, https://b.example.com/cb"},
	}
	for _, v := range httpsVars {
		for _, bad := range []string{"http://app.example.com/x", "/relative/path", "https://", "ftp://app.example.com"} {
			t.Run("error - production requires an absolute https URL in "+v.name+": "+bad, func(t *testing.T) {
				productionEnv(t)
				value := bad
				if v.name == "OAUTH_CALLBACK_ALLOW_LIST" {
					value = v.value + ", " + bad
				}
				t.Setenv(v.name, value)

				cfg, err := config.Load()

				require.Error(t, err)
				assert.Contains(t, err.Error(), v.name)
				assert.Nil(t, cfg)
			})
		}
	}

	t.Run("error - production requires API_URL", func(t *testing.T) {
		productionEnv(t)
		t.Setenv("API_URL", "")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "API_URL")
		assert.Nil(t, cfg)
	})

	t.Run("allows empty OAUTH_CALLBACK_ALLOW_LIST outside production", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("OAUTH_CALLBACK_ALLOW_LIST", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Empty(t, cfg.OAuth.CallbackAllowList)
	})

	t.Run("applies defaults for optional vars", func(t *testing.T) {
		t.Setenv("API_ENV", "development")
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_PORT", "")
		t.Setenv("RATE_LIMIT_REQUESTS_PER_SECOND", "")
		t.Setenv("RATE_LIMIT_BURST", "")
		t.Setenv("RATE_LIMIT_CREDENTIALS_PER_MINUTE", "")
		t.Setenv("RATE_LIMIT_CREDENTIALS_BURST", "")
		t.Setenv("OAUTH_CALLBACK_ALLOW_LIST", "")
		t.Setenv("CORS_ALLOWED_ORIGINS", "")
		t.Setenv("CORS_ALLOWED_METHODS", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, "8080", cfg.Port)
		assert.Equal(t, 20.0, cfg.RateLimit.RequestsPerSecond)
		assert.Equal(t, 50, cfg.RateLimit.Burst)
		assert.Equal(t, 5.0, cfg.RateLimit.CredentialsPerMinute)
		assert.Equal(t, 10, cfg.RateLimit.CredentialsBurst)
		assert.Equal(t, []string{}, cfg.OAuth.CallbackAllowList)
		assert.Equal(t, []string{}, cfg.CORS.AllowedOrigins)
		assert.Equal(t, []string{}, cfg.CORS.AllowedMethods)
	})

	t.Run("reads and parses all optional vars", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "production")
		t.Setenv("API_PORT", "9090")
		t.Setenv("API_URL", "https://api.example.com")
		t.Setenv("GOOGLE_CLIENT_ID", "google-id")
		t.Setenv("GOOGLE_CLIENT_SECRET", "google-secret")
		t.Setenv("GITHUB_CLIENT_ID", "github-id")
		t.Setenv("GITHUB_CLIENT_SECRET", "github-secret")
		t.Setenv("MICROSOFT_CLIENT_ID", "microsoft-id")
		t.Setenv("MICROSOFT_CLIENT_SECRET", "microsoft-secret")
		t.Setenv("OAUTH_CALLBACK_ALLOW_LIST", "https://a.com/cb, https://b.com/cb")
		t.Setenv("CORS_ALLOWED_ORIGINS", "http://a.com, http://b.com")
		t.Setenv("CORS_ALLOWED_METHODS", "GET, POST")
		t.Setenv("RATE_LIMIT_REQUESTS_PER_SECOND", "5.5")
		t.Setenv("RATE_LIMIT_BURST", "10")
		t.Setenv("RATE_LIMIT_CREDENTIALS_PER_MINUTE", "2.5")
		t.Setenv("RATE_LIMIT_CREDENTIALS_BURST", "3")
		t.Setenv("DB_STATS_LOG_INTERVAL", "1m")
		t.Setenv("RESEND_API_KEY", "re_key")
		t.Setenv("EMAIL_FROM", "no-reply@example.com")
		t.Setenv("EMAIL_CHANGE_REVERT_URL", "https://app.example.com/revert-email-change")
		t.Setenv("EMAIL_OAUTH_LINK_REVERT_URL", "https://app.example.com/revert-oauth-link")
		t.Setenv("ORGANIZATION_INVITATION_URL", "https://app.example.com/invitations")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, "production", cfg.Env)
		assert.True(t, cfg.IsProduction())
		assert.False(t, cfg.IsDevelopment())
		assert.Equal(t, "9090", cfg.Port)
		assert.Equal(t, "https://api.example.com", cfg.APIURL)
		assert.Equal(t, validJWTSecret, cfg.JWTSecret)
		assert.Equal(t, config.OAuthProviderCredentials{ClientID: "google-id", ClientSecret: "google-secret"}, cfg.OAuth.Google)
		assert.Equal(t, config.OAuthProviderCredentials{ClientID: "github-id", ClientSecret: "github-secret"}, cfg.OAuth.GitHub)
		assert.Equal(t, config.OAuthProviderCredentials{ClientID: "microsoft-id", ClientSecret: "microsoft-secret"}, cfg.OAuth.Microsoft)
		assert.Equal(t, []string{"https://a.com/cb", "https://b.com/cb"}, cfg.OAuth.CallbackAllowList)
		assert.Equal(t, []string{"http://a.com", "http://b.com"}, cfg.CORS.AllowedOrigins)
		assert.Equal(t, []string{"GET", "POST"}, cfg.CORS.AllowedMethods)
		assert.Equal(t, 5.5, cfg.RateLimit.RequestsPerSecond)
		assert.Equal(t, 10, cfg.RateLimit.Burst)
		assert.Equal(t, 2.5, cfg.RateLimit.CredentialsPerMinute)
		assert.Equal(t, 3, cfg.RateLimit.CredentialsBurst)
		assert.Equal(t, time.Minute, cfg.DBStatsLogInterval)
		assert.Equal(t, config.EmailConfig{
			ResendAPIKey:              "re_key",
			From:                      "no-reply@example.com",
			ChangeRevertURL:           "https://app.example.com/revert-email-change",
			OAuthLinkRevertURL:        "https://app.example.com/revert-oauth-link",
			OrganizationInvitationURL: "https://app.example.com/invitations",
		}, cfg.Email)
	})

	t.Run("applies telemetry defaults", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("OTEL_ENABLED", "")
		t.Setenv("OTEL_SERVICE_NAME", "")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
		t.Setenv("OTEL_TRACES_SAMPLER_ARG", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, config.TelemetryConfig{
			Enabled:     false,
			ServiceName: "go-net-http-auth-base",
			Endpoint:    "http://localhost:4318",
			SampleRatio: 1,
		}, cfg.Telemetry)
	})

	t.Run("reads and parses telemetry vars", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("OTEL_ENABLED", "true")
		t.Setenv("OTEL_SERVICE_NAME", "my-service")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.example.com:4318")
		t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, config.TelemetryConfig{
			Enabled:     true,
			ServiceName: "my-service",
			Endpoint:    "https://collector.example.com:4318",
			SampleRatio: 0.25,
		}, cfg.Telemetry)
	})

	t.Run("organizations are disabled by default", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("ORGANIZATIONS_ENABLED", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.False(t, cfg.OrganizationsEnabled)
	})

	t.Run("reads ORGANIZATIONS_ENABLED", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("ORGANIZATIONS_ENABLED", "true")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.True(t, cfg.OrganizationsEnabled)
	})

	t.Run("error - ORGANIZATIONS_ENABLED is invalid", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("ORGANIZATIONS_ENABLED", "maybe")

		cfg, err := config.Load()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "ORGANIZATIONS_ENABLED")
		assert.Nil(t, cfg)
	})

	telemetryErrors := []struct{ name, value, errVar string }{
		{"OTEL_ENABLED", "maybe", "OTEL_ENABLED"},
		{"OTEL_TRACES_SAMPLER_ARG", "abc", "OTEL_TRACES_SAMPLER_ARG"},
		{"OTEL_TRACES_SAMPLER_ARG", "-0.1", "OTEL_TRACES_SAMPLER_ARG"},
		{"OTEL_TRACES_SAMPLER_ARG", "1.1", "OTEL_TRACES_SAMPLER_ARG"},
		{"OTEL_TRACES_SAMPLER_ARG", "NaN", "OTEL_TRACES_SAMPLER_ARG"},
	}

	for _, tc := range telemetryErrors {
		t.Run("error - "+tc.name+" is invalid: "+tc.value, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "development")
			t.Setenv(tc.name, tc.value)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errVar)
			assert.Nil(t, cfg)
		})
	}

	for _, endpoint := range []string{"collector:4318", "ftp://collector:4318", "http://", "://bad"} {
		t.Run("error - OTEL_EXPORTER_OTLP_ENDPOINT is invalid when enabled: "+endpoint, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "development")
			t.Setenv("OTEL_ENABLED", "true")
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "OTEL_EXPORTER_OTLP_ENDPOINT")
			assert.Nil(t, cfg)
		})
	}

	t.Run("ignores invalid OTEL_EXPORTER_OTLP_ENDPOINT when disabled", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("OTEL_ENABLED", "false")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4318")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, "collector:4318", cfg.Telemetry.Endpoint)
	})

	invalidValues := []struct{ name, value string }{
		{"SESSION_MAX_AGE", "abc"},
		{"MAX_SESSIONS_PER_USER", "abc"},
		{"RATE_LIMIT_REQUESTS_PER_SECOND", "abc"},
		{"RATE_LIMIT_REQUESTS_PER_SECOND", "0"},
		{"RATE_LIMIT_REQUESTS_PER_SECOND", "-1"},
		{"RATE_LIMIT_REQUESTS_PER_SECOND", "NaN"},
		{"RATE_LIMIT_REQUESTS_PER_SECOND", "Inf"},
		{"RATE_LIMIT_REQUESTS_PER_SECOND", "-Inf"},
		{"RATE_LIMIT_BURST", "abc"},
		{"RATE_LIMIT_BURST", "0"},
		{"RATE_LIMIT_CREDENTIALS_PER_MINUTE", "abc"},
		{"RATE_LIMIT_CREDENTIALS_PER_MINUTE", "0"},
		{"RATE_LIMIT_CREDENTIALS_PER_MINUTE", "-1"},
		{"RATE_LIMIT_CREDENTIALS_PER_MINUTE", "NaN"},
		{"RATE_LIMIT_CREDENTIALS_PER_MINUTE", "Inf"},
		{"RATE_LIMIT_CREDENTIALS_BURST", "abc"},
		{"RATE_LIMIT_CREDENTIALS_BURST", "0"},
		{"DB_STATS_LOG_INTERVAL", "abc"},
		{"DB_STATS_LOG_INTERVAL", "0s"},
		{"DB_MAX_CONNS", "abc"},
		{"DB_MAX_CONNS", "0"},
		{"DB_MIN_CONNS", "abc"},
		{"DB_MIN_CONNS", "-1"},
		{"DB_MAX_CONN_LIFETIME", "abc"},
		{"DB_MAX_CONN_LIFETIME", "0s"},
		{"DB_MAX_CONN_IDLE_TIME", "abc"},
		{"DB_MAX_CONN_IDLE_TIME", "-1m"},
		{"DB_HEALTH_CHECK_PERIOD", "abc"},
		{"DB_HEALTH_CHECK_PERIOD", "0s"},
		{"DB_CONNECT_TIMEOUT", "abc"},
		{"DB_CONNECT_TIMEOUT", "0s"},
		{"DB_SLOW_QUERY_THRESHOLD", "500"},
		{"DB_SLOW_QUERY_THRESHOLD", "-1ms"},
	}

	for _, tc := range invalidValues {
		t.Run("error - "+tc.name+" is invalid: "+tc.value, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "development")
			t.Setenv(tc.name, tc.value)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.name)
			assert.Nil(t, cfg)
		})
	}

	t.Run("TRUSTED_PROXIES is empty by default", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("TRUSTED_PROXIES", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Empty(t, cfg.TrustedProxies)
	})

	t.Run("parses TRUSTED_PROXIES CIDRs and bare IPs", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.5,, 2001:db8::1 ,fd00::/8")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.168.1.5/32"),
			netip.MustParsePrefix("2001:db8::1/128"),
			netip.MustParsePrefix("fd00::/8"),
		}, cfg.TrustedProxies)
	})

	for _, value := range []string{"abc", "10.0.0.0/33", "10.0.0.1,nope", "10.0.0.1/abc"} {
		t.Run("error - TRUSTED_PROXIES is invalid: "+value, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "development")
			t.Setenv("TRUSTED_PROXIES", value)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "TRUSTED_PROXIES")
			assert.Nil(t, cfg)
		})
	}

	emailVars := map[string]string{
		"RESEND_API_KEY":              "re_key",
		"EMAIL_FROM":                  "no-reply@example.com",
		"EMAIL_CHANGE_REVERT_URL":     "https://app.example.com/revert-email-change",
		"EMAIL_OAUTH_LINK_REVERT_URL": "https://app.example.com/revert-oauth-link",
	}

	for name := range emailVars {
		t.Run("returns error outside development when "+name+" is missing", func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "production")
			t.Setenv("OAUTH_CALLBACK_ALLOW_LIST", "https://a.com/cb")
			for k, v := range emailVars {
				t.Setenv(k, v)
			}
			t.Setenv(name, "")

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), name)
			assert.Nil(t, cfg)
		})
	}

	for _, value := range []string{"", "prod", "staging", "Production"} {
		t.Run("error - API_ENV must be development or production: "+value, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", value)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "API_ENV")
			assert.Nil(t, cfg)
		})
	}

	t.Run("defaults SESSION_MAX_AGE to 30 days", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("SESSION_MAX_AGE", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, 30*24*time.Hour, cfg.SessionMaxAge)
	})

	t.Run("reads SESSION_MAX_AGE", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("SESSION_MAX_AGE", "72h")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, 72*time.Hour, cfg.SessionMaxAge)
	})

	for _, value := range []string{"0s", "-1h"} {
		t.Run("returns error when SESSION_MAX_AGE is not positive: "+value, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "development")
			t.Setenv("SESSION_MAX_AGE", value)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "SESSION_MAX_AGE")
			assert.Nil(t, cfg)
		})
	}

	t.Run("defaults MAX_SESSIONS_PER_USER to 10", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("MAX_SESSIONS_PER_USER", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, 10, cfg.MaxSessionsPerUser)
	})

	t.Run("reads MAX_SESSIONS_PER_USER", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("MAX_SESSIONS_PER_USER", "3")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, 3, cfg.MaxSessionsPerUser)
	})

	for _, value := range []string{"0", "-1"} {
		t.Run("returns error when MAX_SESSIONS_PER_USER is not positive: "+value, func(t *testing.T) {
			t.Setenv("JWT_SECRET", validJWTSecret)
			t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
			t.Setenv("API_ENV", "development")
			t.Setenv("MAX_SESSIONS_PER_USER", value)

			cfg, err := config.Load()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "MAX_SESSIONS_PER_USER")
			assert.Nil(t, cfg)
		})
	}

	t.Run("allows missing email vars in development", func(t *testing.T) {
		t.Setenv("JWT_SECRET", validJWTSecret)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("API_ENV", "development")
		t.Setenv("RESEND_API_KEY", "")
		t.Setenv("EMAIL_FROM", "")
		t.Setenv("EMAIL_CHANGE_REVERT_URL", "")
		t.Setenv("EMAIL_OAUTH_LINK_REVERT_URL", "")
		t.Setenv("ORGANIZATION_INVITATION_URL", "")

		cfg, err := config.Load()

		require.NoError(t, err)
		assert.Equal(t, config.EmailConfig{}, cfg.Email)
	})
}

func TestLoadDatabaseConfig(t *testing.T) {
	t.Run("uses defaults when env vars are unset", func(t *testing.T) {
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("DB_MAX_CONNS", "")
		t.Setenv("DB_MIN_CONNS", "")
		t.Setenv("DB_MAX_CONN_LIFETIME", "")
		t.Setenv("DB_MAX_CONN_IDLE_TIME", "")
		t.Setenv("DB_HEALTH_CHECK_PERIOD", "")
		t.Setenv("DB_CONNECT_TIMEOUT", "")
		t.Setenv("DB_SLOW_QUERY_THRESHOLD", "")

		cfg, err := config.LoadDatabaseConfig()

		require.NoError(t, err)
		assert.Equal(t, 200*time.Millisecond, cfg.SlowQueryThreshold)
		assert.Equal(t, int32(25), cfg.MaxConns)
		assert.Equal(t, int32(5), cfg.MinConns)
		assert.Equal(t, time.Hour, cfg.MaxConnLifetime)
		assert.Equal(t, 30*time.Minute, cfg.MaxConnIdleTime)
		assert.Equal(t, time.Minute, cfg.HealthCheckPeriod)
		assert.Equal(t, 15*time.Second, cfg.ConnectTimeout)
	})

	t.Run("reads values from env", func(t *testing.T) {
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/db")
		t.Setenv("DB_MAX_CONNS", "10")
		t.Setenv("DB_MIN_CONNS", "2")
		t.Setenv("DB_MAX_CONN_LIFETIME", "2h")
		t.Setenv("DB_MAX_CONN_IDLE_TIME", "15m")
		t.Setenv("DB_HEALTH_CHECK_PERIOD", "30s")
		t.Setenv("DB_CONNECT_TIMEOUT", "5s")
		t.Setenv("DB_SLOW_QUERY_THRESHOLD", "500ms")

		cfg, err := config.LoadDatabaseConfig()

		require.NoError(t, err)
		assert.Equal(t, 500*time.Millisecond, cfg.SlowQueryThreshold)
		assert.Equal(t, int32(10), cfg.MaxConns)
		assert.Equal(t, int32(2), cfg.MinConns)
		assert.Equal(t, 2*time.Hour, cfg.MaxConnLifetime)
		assert.Equal(t, 15*time.Minute, cfg.MaxConnIdleTime)
		assert.Equal(t, 30*time.Second, cfg.HealthCheckPeriod)
		assert.Equal(t, 5*time.Second, cfg.ConnectTimeout)
	})

	t.Run("accepts zero DB_SLOW_QUERY_THRESHOLD", func(t *testing.T) {
		t.Setenv("DB_SLOW_QUERY_THRESHOLD", "0s")

		cfg, err := config.LoadDatabaseConfig()

		require.NoError(t, err)
		assert.Equal(t, time.Duration(0), cfg.SlowQueryThreshold)
	})

	t.Run("error - DB_MIN_CONNS exceeds DB_MAX_CONNS", func(t *testing.T) {
		t.Setenv("DB_MAX_CONNS", "5")
		t.Setenv("DB_MIN_CONNS", "20")

		_, err := config.LoadDatabaseConfig()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "DB_MIN_CONNS")
	})

	for _, tc := range []struct{ name, value string }{
		{"DB_MAX_CONNS", "abc"},
		{"DB_MAX_CONNS", "3000000000"},
		{"DB_MAX_CONNS", "0"},
		{"DB_CONNECT_TIMEOUT", "abc"},
		{"DB_SLOW_QUERY_THRESHOLD", "500"},
		{"DB_SLOW_QUERY_THRESHOLD", "-1ms"},
	} {
		t.Run("error - "+tc.name+" is invalid: "+tc.value, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)

			_, err := config.LoadDatabaseConfig()

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.name)
		})
	}
}
