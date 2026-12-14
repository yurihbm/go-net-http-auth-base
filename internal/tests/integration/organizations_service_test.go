package integration_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/services"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOrganizationsService_RemoveMember(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration tests in short mode.")
	}
	ctx := context.Background()
	f := newUsersServiceFixture()
	service := services.NewOrganizationsService(f.organizations, f.transactor)

	t.Run("error - two owners leaving at once leave one owner behind", func(t *testing.T) {
		truncateTables(ctx, ownerDB)

		for i := range 10 {
			first, err := f.users.Create(ctx, domain.User{Name: "First", Email: fmt.Sprintf("first-%d@example.com", i), Role: domain.RoleUser})
			require.NoError(t, err)
			second, err := f.users.Create(ctx, domain.User{Name: "Second", Email: fmt.Sprintf("second-%d@example.com", i), Role: domain.RoleUser})
			require.NoError(t, err)
			organization, err := f.organizations.CreateWithOwner(asActor(first), domain.Organization{Name: "Acme"}, first.UUID)
			require.NoError(t, err)
			_, err = f.organizations.AddMember(asActor(first), domain.OrganizationMember{
				OrganizationUUID: organization.UUID,
				UserUUID:         second.UUID,
				Role:             domain.OrganizationRoleOwner,
			})
			require.NoError(t, err)

			var wg sync.WaitGroup
			errs := make([]error, 2)
			start := make(chan struct{})
			for j, user := range []*domain.User{first, second} {
				wg.Go(func() {
					<-start
					actor := domain.Actor{UUID: user.UUID, Role: user.Role}
					errs[j] = service.RemoveMember(asActor(user), actor, organization.UUID, user.UUID)
				})
			}
			close(start)
			wg.Wait()

			var conflicts int
			for _, err := range errs {
				if err != nil {
					var conflictErr *domain.ConflictError
					require.ErrorAs(t, err, &conflictErr)
					assert.Equal(t, "organizations.members.lastOwner", conflictErr.Error())
					conflicts++
				}
			}
			assert.Equal(t, 1, conflicts)
			var owners int
			require.NoError(t, ownerDB.QueryRow(ctx, "SELECT COUNT(*) FROM organization_members WHERE organization_uuid = $1 AND role = 'owner'", organization.UUID).Scan(&owners))
			assert.Equal(t, 1, owners)
		}
	})
}
