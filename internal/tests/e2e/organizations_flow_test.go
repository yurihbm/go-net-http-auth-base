package e2e_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/repositories"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addOrganizationMember(t *testing.T, owner seededUser, organizationUUID string, member seededUser, role domain.OrganizationRole) {
	t.Helper()

	ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: owner.UUID, Role: domain.RoleUser})
	_, err := repositories.NewOrganizationsPostgresRepository(repositories.NewScopedDB(testDB)).AddMember(ctx, domain.OrganizationMember{
		OrganizationUUID: organizationUUID,
		UserUUID:         member.UUID,
		Role:             role,
	})
	require.NoError(t, err)
}

func decodeData[T any](t *testing.T, resp response) T {
	t.Helper()

	var data T
	require.NoError(t, json.Unmarshal(resp.Body.Data, &data))
	return data
}

func TestOrganizationsFlow(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping e2e test in short mode")
	}
	truncateTables(t, context.Background(), ownerDB)

	owner, member, outsider, admin := seedUser(t), seedUser(t), seedUser(t), seedAdmin(t)
	ownerClient, memberClient, outsiderClient, adminClient := newClient(t), newClient(t), newClient(t), newClient(t)
	require.Equal(t, http.StatusOK, ownerClient.login(owner.Email, owner.Password).Status)
	require.Equal(t, http.StatusOK, memberClient.login(member.Email, member.Password).Status)
	require.Equal(t, http.StatusOK, outsiderClient.login(outsider.Email, outsider.Password).Status)
	require.Equal(t, http.StatusOK, adminClient.login(admin.Email, admin.Password).Status)

	var personal domain.OrganizationMembership
	t.Run("every user starts with the personal organization", func(t *testing.T) {
		resp := ownerClient.do(http.MethodGet, "/users/me/organizations", nil)

		require.Equal(t, http.StatusOK, resp.Status)
		memberships := decodeData[[]domain.OrganizationMembership](t, resp)
		require.Len(t, memberships, 1)
		personal = memberships[0]
		assert.True(t, personal.Personal)
		assert.Equal(t, domain.OrganizationRoleOwner, personal.Role)
	})

	var organization domain.Organization
	t.Run("a user creates a shared organization and becomes its owner", func(t *testing.T) {
		resp := ownerClient.do(http.MethodPost, "/organizations", domain.CreateOrganizationDTO{Name: "Acme"})

		require.Equal(t, http.StatusCreated, resp.Status)
		organization = decodeData[domain.Organization](t, resp)
		assert.Equal(t, "Acme", organization.Name)
		assert.False(t, organization.Personal)
		addOrganizationMember(t, owner, organization.UUID, member, domain.OrganizationRoleViewer)
	})

	organizationPath := "/organizations/" + organization.UUID
	memberPath := organizationPath + "/members/" + member.UUID
	ownerPath := organizationPath + "/members/" + owner.UUID

	t.Run("a member reads the organization and its members", func(t *testing.T) {
		require.Equal(t, http.StatusOK, memberClient.do(http.MethodGet, organizationPath, nil).Status)

		resp := memberClient.do(http.MethodGet, organizationPath+"/members", nil)

		require.Equal(t, http.StatusOK, resp.Status)
		members := decodeData[[]domain.OrganizationMemberDetails](t, resp)
		assert.Len(t, members, 2)
	})

	t.Run("an outsider does not see the organization", func(t *testing.T) {
		assert.Equal(t, http.StatusNotFound, outsiderClient.do(http.MethodGet, organizationPath, nil).Status)
		assert.Equal(t, http.StatusNotFound, outsiderClient.do(http.MethodGet, organizationPath+"/members", nil).Status)
		assert.Equal(t, http.StatusNotFound, outsiderClient.do(http.MethodPatch, organizationPath, map[string]string{"name": "Hijacked"}).Status)
	})

	t.Run("a viewer cannot manage the organization", func(t *testing.T) {
		resp := memberClient.do(http.MethodPatch, organizationPath, map[string]string{"name": "Renamed"})

		assert.Equal(t, http.StatusForbidden, resp.Status)
		assert.Equal(t, "organizations.forbidden", resp.Body.Error)
	})

	t.Run("the owner renames the organization and promotes the member", func(t *testing.T) {
		renamed := ownerClient.do(http.MethodPatch, organizationPath, map[string]string{"name": "Acme Inc"})
		require.Equal(t, http.StatusOK, renamed.Status)
		assert.Equal(t, "Acme Inc", decodeData[domain.Organization](t, renamed).Name)

		promoted := ownerClient.do(http.MethodPatch, memberPath, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleEditor})
		require.Equal(t, http.StatusOK, promoted.Status)
		assert.Equal(t, domain.OrganizationRoleEditor, decodeData[domain.OrganizationMember](t, promoted).Role)
	})

	t.Run("the last owner can neither step down nor leave", func(t *testing.T) {
		demoted := ownerClient.do(http.MethodPatch, ownerPath, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleEditor})
		assert.Equal(t, http.StatusConflict, demoted.Status)
		assert.Equal(t, "organizations.members.lastOwner", demoted.Body.Error)

		left := ownerClient.do(http.MethodDelete, ownerPath, nil)
		assert.Equal(t, http.StatusConflict, left.Status)
	})

	t.Run("the last owner of an organization with members cannot delete the account", func(t *testing.T) {
		ownerClient.stepUp(owner.Email)

		resp := ownerClient.do(http.MethodDelete, "/users/"+owner.UUID, nil)

		assert.Equal(t, http.StatusConflict, resp.Status)
		assert.Equal(t, "users.delete.soleOrganizationOwner", resp.Body.Error)
	})

	t.Run("the personal organization accepts no member changes and is not deletable", func(t *testing.T) {
		personalPath := "/organizations/" + personal.UUID

		changed := ownerClient.do(http.MethodPatch, personalPath+"/members/"+owner.UUID, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleViewer})
		assert.Equal(t, http.StatusConflict, changed.Status)
		assert.Equal(t, "organizations.personal.members", changed.Body.Error)

		deleted := ownerClient.do(http.MethodDelete, personalPath, nil)
		assert.Equal(t, http.StatusConflict, deleted.Status)
		assert.Equal(t, "organizations.personal.delete", deleted.Body.Error)
	})

	t.Run("the owner transfers ownership and leaves", func(t *testing.T) {
		promoted := ownerClient.do(http.MethodPatch, memberPath, domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleOwner})
		require.Equal(t, http.StatusOK, promoted.Status)

		left := ownerClient.do(http.MethodDelete, ownerPath, nil)
		require.Equal(t, http.StatusNoContent, left.Status)

		assert.Equal(t, http.StatusNotFound, ownerClient.do(http.MethodGet, organizationPath, nil).Status)
	})

	t.Run("an admin sees and manages any organization", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, adminClient.do(http.MethodGet, organizationPath, nil).Status)

		listed := adminClient.do(http.MethodGet, "/organizations", nil)
		require.Equal(t, http.StatusOK, listed.Status)
		assert.Len(t, decodeData[[]domain.Organization](t, listed), 5)

		renamed := adminClient.do(http.MethodPatch, organizationPath, map[string]string{"name": "Renamed by admin"})
		assert.Equal(t, http.StatusOK, renamed.Status)
	})

	t.Run("only admins list every organization", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, memberClient.do(http.MethodGet, "/organizations", nil).Status)
	})

	t.Run("deleting the organization needs a step-up", func(t *testing.T) {
		denied := memberClient.do(http.MethodDelete, organizationPath, nil)
		require.Equal(t, http.StatusForbidden, denied.Status)
		assert.Equal(t, "auth.stepUp.required", denied.Body.Error)

		memberClient.stepUp(member.Email)
		deleted := memberClient.do(http.MethodDelete, organizationPath, nil)

		require.Equal(t, http.StatusNoContent, deleted.Status)
		assert.Equal(t, http.StatusNotFound, adminClient.do(http.MethodGet, organizationPath, nil).Status)
	})
}

func TestOrganizationsDisabled(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping e2e test in short mode")
	}

	for _, path := range []string{"/organizations", "/users/me/organizations", "/users/me/organization-invitations"} {
		t.Run(path+" is not registered", func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, organizationsDisabledURL+path, nil)
			require.NoError(t, err)

			disabled := send(t, http.DefaultClient, req)
			enabled := newClient(t).do(http.MethodGet, path, nil)

			assert.Equal(t, http.StatusNotFound, disabled.Status)
			assert.Equal(t, http.StatusUnauthorized, enabled.Status)
		})
	}
}
