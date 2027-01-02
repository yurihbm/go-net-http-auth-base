package factories

import (
	"context"
	"net"
	"net/http"

	"go-net-http-auth-base/config"
	"go-net-http-auth-base/internal/telemetry"
)

func NewHandler(ctx context.Context, deps *Dependencies, cfg *config.Config, tel *telemetry.Telemetry, commit string) http.Handler {
	mux := http.NewServeMux()
	credentialsLimiter := CredentialsRateLimitFactory(ctx, cfg.RateLimit)
	UsersFactory(deps, cfg, credentialsLimiter).RegisterRoutes(mux)
	AuthFactory(deps, cfg, credentialsLimiter).RegisterRoutes(mux)
	HealthFactory(deps, commit).RegisterRoutes(mux)
	AuditFactory(deps).RegisterRoutes(mux)
	FeatureFlagsFactory(deps).RegisterRoutes(mux)
	if cfg.OrganizationsEnabled {
		OrganizationsFactory(deps).RegisterRoutes(mux)
		OrganizationInvitationsFactory(deps).RegisterRoutes(mux)
	}
	DocsFactory(deps).RegisterRoutes(mux)

	rateLimitMiddleware := RateLimitFactory(ctx, cfg.RateLimit)
	corsMiddleware := CORSFactory(cfg.CORS)
	loggerMiddleware := LoggerFactory()
	recoverMiddleware := RecoverFactory()
	telemetryMiddleware := TelemetryFactory(tel, net.JoinHostPort(cfg.Telemetry.ServiceName, cfg.Port))
	requestIDMiddleware := RequestUUIDFactory()
	requestContextDataMiddleware := RequestContextDataFactory()
	clientIPMiddleware := ClientIPFactory(cfg.TrustedProxies)
	securityHeadersMiddleware := SecurityHeadersFactory(cfg)
	return requestContextDataMiddleware.Use(
		clientIPMiddleware.Use(
			securityHeadersMiddleware.Use(
				requestIDMiddleware.Use(
					telemetryMiddleware.Use(
						loggerMiddleware.Use(
							recoverMiddleware.Use(
								corsMiddleware.Use(
									rateLimitMiddleware.Use(
										mux,
									),
								),
							),
						),
					),
				),
			),
		),
	)
}
