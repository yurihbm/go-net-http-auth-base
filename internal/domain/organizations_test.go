package domain_test

import (
	"context"
	"testing"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/assert"
)

func TestOrganizationRole_IsValid(t *testing.T) {
	cases := []struct {
		role domain.OrganizationRole
		want bool
	}{
		{domain.OrganizationRoleOwner, true},
		{domain.OrganizationRoleEditor, true},
		{domain.OrganizationRoleViewer, true},
		{"admin", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.role), func(t *testing.T) {
			assert.Equal(t, tc.want, tc.role.IsValid())
		})
	}
}

func TestOrganizationRole_CanEdit(t *testing.T) {
	cases := []struct {
		role domain.OrganizationRole
		want bool
	}{
		{domain.OrganizationRoleOwner, true},
		{domain.OrganizationRoleEditor, true},
		{domain.OrganizationRoleViewer, false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.role), func(t *testing.T) {
			assert.Equal(t, tc.want, tc.role.CanEdit())
		})
	}
}

func TestOrganizationRole_CanManage(t *testing.T) {
	cases := []struct {
		role domain.OrganizationRole
		want bool
	}{
		{domain.OrganizationRoleOwner, true},
		{domain.OrganizationRoleEditor, false},
		{domain.OrganizationRoleViewer, false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.role), func(t *testing.T) {
			assert.Equal(t, tc.want, tc.role.CanManage())
		})
	}
}

func TestOrganizationAccess_CanEdit(t *testing.T) {
	t.Run("success - editor", func(t *testing.T) {
		assert.True(t, domain.OrganizationAccess{Role: domain.OrganizationRoleEditor}.CanEdit())
	})

	t.Run("success - admin without membership", func(t *testing.T) {
		assert.True(t, domain.OrganizationAccess{Admin: true}.CanEdit())
	})

	t.Run("error - viewer", func(t *testing.T) {
		assert.False(t, domain.OrganizationAccess{Role: domain.OrganizationRoleViewer}.CanEdit())
	})
}

func TestOrganizationAccess_CanManage(t *testing.T) {
	t.Run("success - owner", func(t *testing.T) {
		assert.True(t, domain.OrganizationAccess{Role: domain.OrganizationRoleOwner}.CanManage())
	})

	t.Run("success - admin without membership", func(t *testing.T) {
		assert.True(t, domain.OrganizationAccess{Admin: true}.CanManage())
	})

	t.Run("error - editor", func(t *testing.T) {
		assert.False(t, domain.OrganizationAccess{Role: domain.OrganizationRoleEditor}.CanManage())
	})
}

func TestContextWithOrganizationAccess(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		access := domain.OrganizationAccess{OrganizationUUID: "organization-uuid", Role: domain.OrganizationRoleViewer}

		got, ok := domain.OrganizationAccessFromContext(domain.ContextWithOrganizationAccess(context.Background(), access))

		assert.True(t, ok)
		assert.Equal(t, access, got)
	})

	t.Run("error - missing", func(t *testing.T) {
		got, ok := domain.OrganizationAccessFromContext(context.Background())

		assert.False(t, ok)
		assert.Equal(t, domain.OrganizationAccess{}, got)
	})
}
