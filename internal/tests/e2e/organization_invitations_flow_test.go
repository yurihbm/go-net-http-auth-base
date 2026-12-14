package e2e_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOrganizationInvitationsFlow(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping e2e test in short mode")
	}
	truncateTables(t, context.Background(), ownerDB)

	owner, invitee, outsider := seedUser(t), seedUser(t), seedUser(t)
	ownerClient, inviteeClient, outsiderClient := newClient(t), newClient(t), newClient(t)
	require.Equal(t, http.StatusOK, ownerClient.login(owner.Email, owner.Password).Status)
	require.Equal(t, http.StatusOK, inviteeClient.login(invitee.Email, invitee.Password).Status)
	require.Equal(t, http.StatusOK, outsiderClient.login(outsider.Email, outsider.Password).Status)

	created := ownerClient.do(http.MethodPost, "/organizations", domain.CreateOrganizationDTO{Name: "Acme"})
	require.Equal(t, http.StatusCreated, created.Status)
	organization := decodeData[domain.Organization](t, created)
	organizationPath := "/organizations/" + organization.UUID

	var invitation domain.OrganizationInvitation
	t.Run("the owner invites an existing user, who gets an email without a secret", func(t *testing.T) {
		resp := ownerClient.do(http.MethodPost, organizationPath+"/invitations", domain.CreateOrganizationInvitationDTO{
			Email: strings.ToUpper(invitee.Email),
			Role:  domain.OrganizationRoleViewer,
		})

		require.Equal(t, http.StatusCreated, resp.Status)
		invitation = decodeData[domain.OrganizationInvitation](t, resp)
		assert.Equal(t, invitee.Email, invitation.Email)
		email := mailbox.last(t, invitee.Email)
		assert.Equal(t, "You were invited to join Acme", email.Subject)
		assert.Contains(t, email.Text, "http://app.test/invitations")
		assert.NotContains(t, email.Text, invitation.UUID)
	})

	t.Run("the owner lists the pending invitations", func(t *testing.T) {
		resp := ownerClient.do(http.MethodGet, organizationPath+"/invitations", nil)

		require.Equal(t, http.StatusOK, resp.Status)
		assert.Len(t, decodeData[[]domain.OrganizationInvitation](t, resp), 1)
	})

	t.Run("only the invitee sees the invitation, and not the organization yet", func(t *testing.T) {
		mine := inviteeClient.do(http.MethodGet, "/users/me/organization-invitations", nil)
		require.Equal(t, http.StatusOK, mine.Status)
		invitations := decodeData[[]domain.OrganizationInvitationDetails](t, mine)
		require.Len(t, invitations, 1)
		assert.Equal(t, "Acme", invitations[0].OrganizationName)

		others := outsiderClient.do(http.MethodGet, "/users/me/organization-invitations", nil)
		require.Equal(t, http.StatusOK, others.Status)
		assert.Empty(t, decodeData[[]domain.OrganizationInvitationDetails](t, others))

		assert.Equal(t, http.StatusNotFound, inviteeClient.do(http.MethodGet, organizationPath, nil).Status)
	})

	acceptPath := "/organizations/invitations/" + invitation.UUID + "/accept"

	t.Run("someone else cannot accept it", func(t *testing.T) {
		resp := outsiderClient.do(http.MethodPost, acceptPath, nil)

		assert.Equal(t, http.StatusNotFound, resp.Status)
		assert.Equal(t, "organizations.invitations.notFound", resp.Body.Error)
	})

	t.Run("the invitee accepts and becomes a member with the invited role", func(t *testing.T) {
		resp := inviteeClient.do(http.MethodPost, acceptPath, nil)

		require.Equal(t, http.StatusOK, resp.Status)
		assert.Equal(t, domain.OrganizationRoleViewer, decodeData[domain.OrganizationMember](t, resp).Role)
		assert.Equal(t, http.StatusOK, inviteeClient.do(http.MethodGet, organizationPath, nil).Status)
		assert.Equal(t, http.StatusNotFound, inviteeClient.do(http.MethodPost, acceptPath, nil).Status)
	})

	t.Run("a viewer cannot invite", func(t *testing.T) {
		resp := inviteeClient.do(http.MethodPost, organizationPath+"/invitations", domain.CreateOrganizationInvitationDTO{
			Email: "friend@example.com",
			Role:  domain.OrganizationRoleViewer,
		})

		assert.Equal(t, http.StatusForbidden, resp.Status)
	})

	t.Run("the owner revokes an invitation", func(t *testing.T) {
		revoked := seedUser(t)
		resp := ownerClient.do(http.MethodPost, organizationPath+"/invitations", domain.CreateOrganizationInvitationDTO{Email: revoked.Email, Role: domain.OrganizationRoleEditor})
		require.Equal(t, http.StatusCreated, resp.Status)

		deleted := ownerClient.do(http.MethodDelete, organizationPath+"/invitations/"+decodeData[domain.OrganizationInvitation](t, resp).UUID, nil)

		assert.Equal(t, http.StatusNoContent, deleted.Status)
		revokedClient := newClient(t)
		require.Equal(t, http.StatusOK, revokedClient.login(revoked.Email, revoked.Password).Status)
		mine := revokedClient.do(http.MethodGet, "/users/me/organization-invitations", nil)
		assert.Empty(t, decodeData[[]domain.OrganizationInvitationDetails](t, mine))
	})

	t.Run("the invitee declines an invitation", func(t *testing.T) {
		declining := seedUser(t)
		resp := ownerClient.do(http.MethodPost, organizationPath+"/invitations", domain.CreateOrganizationInvitationDTO{Email: declining.Email, Role: domain.OrganizationRoleEditor})
		require.Equal(t, http.StatusCreated, resp.Status)
		decliningClient := newClient(t)
		require.Equal(t, http.StatusOK, decliningClient.login(declining.Email, declining.Password).Status)

		declined := decliningClient.do(http.MethodPost, "/organizations/invitations/"+decodeData[domain.OrganizationInvitation](t, resp).UUID+"/decline", nil)

		assert.Equal(t, http.StatusNoContent, declined.Status)
		mine := decliningClient.do(http.MethodGet, "/users/me/organization-invitations", nil)
		assert.Empty(t, decodeData[[]domain.OrganizationInvitationDetails](t, mine))
	})

	t.Run("someone without an account signs up and then accepts", func(t *testing.T) {
		newcomer := domain.CreateUserDTO{Name: "New Comer", Email: "newcomer@example.com", Password: "password123"}
		invited := ownerClient.do(http.MethodPost, organizationPath+"/invitations", domain.CreateOrganizationInvitationDTO{Email: newcomer.Email, Role: domain.OrganizationRoleEditor})
		require.Equal(t, http.StatusCreated, invited.Status)

		newcomerClient := newClient(t)
		require.Equal(t, http.StatusAccepted, newcomerClient.do(http.MethodPost, "/users", newcomer).Status)
		verified := newcomerClient.do(http.MethodPost, "/auth/signup/verify", domain.CodeDTO{Code: mailbox.otpCode(t, newcomer.Email)})
		require.Equal(t, http.StatusCreated, verified.Status)

		mine := newcomerClient.do(http.MethodGet, "/users/me/organization-invitations", nil)
		require.Equal(t, http.StatusOK, mine.Status)
		invitations := decodeData[[]domain.OrganizationInvitationDetails](t, mine)
		require.Len(t, invitations, 1)

		accepted := newcomerClient.do(http.MethodPost, "/organizations/invitations/"+invitations[0].UUID+"/accept", nil)
		require.Equal(t, http.StatusOK, accepted.Status)
		assert.Equal(t, domain.OrganizationRoleEditor, decodeData[domain.OrganizationMember](t, accepted).Role)
	})

	t.Run("the personal organization accepts no invitations", func(t *testing.T) {
		memberships := decodeData[[]domain.OrganizationMembership](t, ownerClient.do(http.MethodGet, "/users/me/organizations", nil))
		var personalUUID string
		for _, membership := range memberships {
			if membership.Personal {
				personalUUID = membership.UUID
			}
		}
		require.NotEmpty(t, personalUUID)

		resp := ownerClient.do(http.MethodPost, "/organizations/"+personalUUID+"/invitations", domain.CreateOrganizationInvitationDTO{Email: "friend@example.com", Role: domain.OrganizationRoleViewer})

		assert.Equal(t, http.StatusConflict, resp.Status)
		assert.Equal(t, "organizations.personal.members", resp.Body.Error)
	})
}
