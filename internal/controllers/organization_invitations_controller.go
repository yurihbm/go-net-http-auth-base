package controllers

import (
	"net/http"

	"go-net-http-auth-base/internal/api"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/middlewares"
)

type OrganizationInvitationsController struct {
	invitationsService domain.OrganizationInvitationsService
	auditService       domain.AuditService
	authMiddleware     middlewares.HandlerMiddleware
}

var _ Controller = (*OrganizationInvitationsController)(nil)

func NewOrganizationInvitationsController(
	invitationsService domain.OrganizationInvitationsService,
	auditService domain.AuditService,
	authMiddleware middlewares.HandlerMiddleware,
) *OrganizationInvitationsController {
	return &OrganizationInvitationsController{
		invitationsService: invitationsService,
		auditService:       auditService,
		authMiddleware:     authMiddleware,
	}
}

func (c *OrganizationInvitationsController) RegisterRoutes(router *http.ServeMux) {
	router.HandleFunc("POST /organizations/{organizationUUID}/invitations", c.authMiddleware.Use(c.CreateOrganizationInvitation))
	router.HandleFunc("GET /organizations/{organizationUUID}/invitations", c.authMiddleware.Use(c.ListOrganizationInvitations))
	router.HandleFunc("DELETE /organizations/{organizationUUID}/invitations/{invitationUUID}", c.authMiddleware.Use(c.DeleteOrganizationInvitation))
	router.HandleFunc("GET /users/me/organization-invitations", c.authMiddleware.Use(c.ListMyOrganizationInvitations))
	router.HandleFunc("POST /organizations/invitations/{invitationUUID}/accept", c.authMiddleware.Use(c.AcceptOrganizationInvitation))
	router.HandleFunc("POST /organizations/invitations/{invitationUUID}/decline", c.authMiddleware.Use(c.DeclineOrganizationInvitation))
}

// @Summary		Invite someone to an organization
// @ID			createOrganizationInvitation
// @Description	Stores an invitation for 7 days and emails the address a link to the front end; the link carries no secret. Inviting the same address again replaces the invitation. The role is `editor` or `viewer`; owners are promoted after joining. Requires the `access_token` cookie set by POST /auth/login and the owner role in the organization (or the admin role).
// @Tags			organizations
// @Accept			json
// @Produce		json
// @Param			organizationUUID	path		string											true	"Organization UUID"
// @Param			body				body		domain.CreateOrganizationInvitationDTO			true	"Invitation"
// @Success		201					{object}	api.ResponseBody[domain.OrganizationInvitation]	"Invitation sent"
// @Failure		400					{object}	api.ResponseBody[any]							"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]							"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]							"Not an owner (organizations.forbidden)"
// @Failure		404					{object}	api.ResponseBody[any]							"Not found, or not a member"
// @Failure		409					{object}	api.ResponseBody[any]							"Personal organization (organizations.personal.members)"
// @Failure		429					{object}	api.ResponseBody[any]							"Too many emails to this address"
// @Failure		500					{object}	api.ResponseBody[any]							"Internal server error, or the email could not be sent (organizations.invitations.sendFailed)"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID}/invitations [post]
func (c *OrganizationInvitationsController) CreateOrganizationInvitation(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	dto, err := api.DecodeAndValidate[domain.CreateOrganizationInvitationDTO](r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	invitation, err := c.invitationsService.Create(r.Context(), actorFromRequest(r), organizationUUID, dto)
	audit := domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationInvitationCreate,
		ResourceType: domain.AuditResourceOrganizationInvitation,
		Changes:      map[string]any{"organization_uuid": organizationUUID, "email": dto.Email, "role": dto.Role},
	}
	if invitation != nil {
		audit.ResourceUUID = invitation.UUID
	}
	auditResult(r, c.auditService, audit, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusCreated, api.ResponseBody[domain.OrganizationInvitation]{
		Data:    *invitation,
		Message: "organizations.invitations.create.success",
	})
}

// @Summary		List the invitations of an organization
// @ID			listOrganizationInvitations
// @Description	Lists the pending invitations, newest first. Requires the `access_token` cookie set by POST /auth/login and the owner role in the organization (or the admin role).
// @Tags			organizations
// @Produce		json
// @Param			organizationUUID	path		string												true	"Organization UUID"
// @Param			cursor				query		string												false	"Cursor from meta.next_cursor"
// @Param			limit				query		int													false	"Page size"	minimum(1)	maximum(100)	default(20)
// @Success		200					{object}	api.ResponseBody[[]domain.OrganizationInvitation]	"Invitation page"
// @Failure		400					{object}	api.ResponseBody[any]								"Validation error (organizations.invitations.list.badRequest, organizations.invalidCursor)"
// @Failure		401					{object}	api.ResponseBody[any]								"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]								"Not an owner (organizations.forbidden)"
// @Failure		404					{object}	api.ResponseBody[any]								"Not found, or not a member"
// @Failure		500					{object}	api.ResponseBody[any]								"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID}/invitations [get]
func (c *OrganizationInvitationsController) ListOrganizationInvitations(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	q := r.URL.Query()
	limit, err := parseLimit(q, defaultOrganizationsLimit, "organizations.invitations.list.badRequest")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}
	dto := domain.ListOrganizationInvitationsDTO{Limit: limit}
	if v := q.Get("cursor"); v != "" {
		dto.Cursor = &v
	}

	page, err := c.invitationsService.List(r.Context(), actorFromRequest(r), organizationUUID, dto)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	writeOrganizationsPage(w, page, dto.Limit, "organizations.invitations.list.success")
}

// @Summary		Revoke an invitation
// @ID			deleteOrganizationInvitation
// @Description	Requires the `access_token` cookie set by POST /auth/login and the owner role in the organization (or the admin role).
// @Tags			organizations
// @Produce		json
// @Param			organizationUUID	path	string	true	"Organization UUID"
// @Param			invitationUUID		path	string	true	"Invitation UUID"
// @Success		204					"Invitation revoked"
// @Failure		400					{object}	api.ResponseBody[any]	"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]	"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]	"Not an owner (organizations.forbidden)"
// @Failure		404					{object}	api.ResponseBody[any]	"Organization or invitation not found"
// @Failure		500					{object}	api.ResponseBody[any]	"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID}/invitations/{invitationUUID} [delete]
func (c *OrganizationInvitationsController) DeleteOrganizationInvitation(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}
	invitationUUID, err := pathUUID(r, "invitationUUID", "organizations.invitations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	err = c.invitationsService.Delete(r.Context(), actorFromRequest(r), organizationUUID, invitationUUID)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationInvitationDelete,
		ResourceType: domain.AuditResourceOrganizationInvitation,
		ResourceUUID: invitationUUID,
		Changes:      map[string]any{"organization_uuid": organizationUUID},
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// @Summary		List my invitations
// @ID			listMyOrganizationInvitations
// @Description	Lists the pending invitations sent to the caller's email, with the organization name, newest first. Requires the `access_token` cookie set by POST /auth/login.
// @Tags			organizations
// @Produce		json
// @Success		200	{object}	api.ResponseBody[[]domain.OrganizationInvitationDetails]	"Pending invitations"
// @Failure		401	{object}	api.ResponseBody[any]									"Unauthorized"
// @Failure		500	{object}	api.ResponseBody[any]									"Internal server error"
// @Security		AccessToken
// @Router			/users/me/organization-invitations [get]
func (c *OrganizationInvitationsController) ListMyOrganizationInvitations(w http.ResponseWriter, r *http.Request) {
	invitations, err := c.invitationsService.ListMine(r.Context())
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[[]domain.OrganizationInvitationDetails]{
		Data:    invitations,
		Message: "organizations.invitations.list.success",
	})
}

// @Summary		Accept an invitation
// @ID			acceptOrganizationInvitation
// @Description	Joins the organization with the invited role and consumes the invitation. Only a pending invitation sent to the caller's email can be accepted. Requires the `access_token` cookie set by POST /auth/login.
// @Tags			organizations
// @Produce		json
// @Param			invitationUUID	path		string										true	"Invitation UUID"
// @Success		200				{object}	api.ResponseBody[domain.OrganizationMember]	"Membership created"
// @Failure		400				{object}	api.ResponseBody[any]						"Validation error"
// @Failure		401				{object}	api.ResponseBody[any]						"Unauthorized"
// @Failure		404				{object}	api.ResponseBody[any]						"No pending invitation for the caller (organizations.invitations.notFound)"
// @Failure		409				{object}	api.ResponseBody[any]						"Already a member (organizations.members.conflict)"
// @Failure		500				{object}	api.ResponseBody[any]						"Internal server error"
// @Security		AccessToken
// @Router			/organizations/invitations/{invitationUUID}/accept [post]
func (c *OrganizationInvitationsController) AcceptOrganizationInvitation(w http.ResponseWriter, r *http.Request) {
	invitationUUID, err := pathUUID(r, "invitationUUID", "organizations.invitations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	member, err := c.invitationsService.Accept(r.Context(), invitationUUID)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationInvitationAccept,
		ResourceType: domain.AuditResourceOrganizationInvitation,
		ResourceUUID: invitationUUID,
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[domain.OrganizationMember]{
		Data:    *member,
		Message: "organizations.invitations.accept.success",
	})
}

// @Summary		Decline an invitation
// @ID			declineOrganizationInvitation
// @Description	Deletes a pending invitation sent to the caller's email. Requires the `access_token` cookie set by POST /auth/login.
// @Tags			organizations
// @Produce		json
// @Param			invitationUUID	path	string	true	"Invitation UUID"
// @Success		204				"Invitation declined"
// @Failure		400				{object}	api.ResponseBody[any]	"Validation error"
// @Failure		401				{object}	api.ResponseBody[any]	"Unauthorized"
// @Failure		404				{object}	api.ResponseBody[any]	"No invitation for the caller (organizations.invitations.notFound)"
// @Failure		500				{object}	api.ResponseBody[any]	"Internal server error"
// @Security		AccessToken
// @Router			/organizations/invitations/{invitationUUID}/decline [post]
func (c *OrganizationInvitationsController) DeclineOrganizationInvitation(w http.ResponseWriter, r *http.Request) {
	invitationUUID, err := pathUUID(r, "invitationUUID", "organizations.invitations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	err = c.invitationsService.Decline(r.Context(), invitationUUID)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationInvitationDecline,
		ResourceType: domain.AuditResourceOrganizationInvitation,
		ResourceUUID: invitationUUID,
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
