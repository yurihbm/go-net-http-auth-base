package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// EnsureRuntimeRole refuses a connection on which row-level security would not
// apply: a superuser, a role with BYPASSRLS or the owner of the tables all skip
// the policies silently, so the API must not start with one of them (ADR-019).
func EnsureRuntimeRole(ctx context.Context, pool *pgxpool.Pool) error {
	var name string
	var superuser, bypassRLS, ownsTables bool
	err := pool.QueryRow(ctx, `
		SELECT
			r.rolname,
			r.rolsuper,
			r.rolbypassrls,
			EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tableowner = current_user)
		FROM pg_roles r
		WHERE r.rolname = current_user`,
	).Scan(&name, &superuser, &bypassRLS, &ownsTables)
	if err != nil {
		return fmt.Errorf("check database role: %w", err)
	}

	hint := "connect DATABASE_URL as a member of app_runtime (ADR-019)"
	switch {
	case superuser:
		return fmt.Errorf("database role %q is a superuser, so row-level security does not apply: %s", name, hint)
	case bypassRLS:
		return fmt.Errorf("database role %q has BYPASSRLS, so row-level security does not apply: %s", name, hint)
	case ownsTables:
		return fmt.Errorf("database role %q owns tables of the schema, so row-level security does not apply to them: %s", name, hint)
	}
	return nil
}
