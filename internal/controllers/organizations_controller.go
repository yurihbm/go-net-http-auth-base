package controllers

import (
	"net/http"

	"go-net-http-auth-base/internal/api"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/middlewares"
)

const defaultOrganizationsLimit = 20

type OrganizationsController struct {
	organizationsService domain.OrganizationsService
	auditService         domain.AuditService
	authMiddleware       middlewares.HandlerMiddleware
	stepUpMiddleware     middlewares.HandlerMiddleware
	adminRoleMiddleware  middlewares.HandlerMiddleware
}

var _ Controller = (*OrganizationsController)(nil)

func NewOrganizationsController(
	organizationsService domain.OrganizationsService,
	auditService domain.AuditService,
	authMiddleware middlewares.HandlerMiddleware,
	stepUpMiddleware middlewares.HandlerMiddleware,
	adminRoleMiddleware middlewares.HandlerMiddleware,
) *OrganizationsController {
	return &OrganizationsController{
		organizationsService: organizationsService,
		auditService:         auditService,
		authMiddleware:       authMiddleware,
		stepUpMiddleware:     stepUpMiddleware,
		adminRoleMiddleware:  adminRoleMiddleware,
	}
}

func (c *OrganizationsController) RegisterRoutes(router *http.ServeMux) {
	router.HandleFunc("GET /users/me/organizations", c.authMiddleware.Use(c.ListMyOrganizations))
	router.HandleFunc("GET /organizations", c.authMiddleware.Use(c.adminRoleMiddleware.Use(c.ListOrganizations)))
	router.HandleFunc("POST /organizations", c.authMiddleware.Use(c.CreateOrganization))
	router.HandleFunc("GET /organizations/{organizationUUID}", c.authMiddleware.Use(c.GetOrganization))
	router.HandleFunc("PATCH /organizations/{organizationUUID}", c.authMiddleware.Use(c.UpdateOrganization))
	router.HandleFunc("DELETE /organizations/{organizationUUID}", c.authMiddleware.Use(c.stepUpMiddleware.Use(c.DeleteOrganization)))
	router.HandleFunc("GET /organizations/{organizationUUID}/members", c.authMiddleware.Use(c.ListOrganizationMembers))
	router.HandleFunc("PATCH /organizations/{organizationUUID}/members/{userUUID}", c.authMiddleware.Use(c.UpdateOrganizationMember))
	router.HandleFunc("DELETE /organizations/{organizationUUID}/members/{userUUID}", c.authMiddleware.Use(c.RemoveOrganizationMember))
}

// @Summary		List my organizations
// @ID			listMyOrganizations
// @Description	Lists the organizations the caller is a member of, with the caller's role, newest first; the personal organization is always one of them. Requires the `access_token` cookie set by POST /auth/login.
// @Tags			organizations
// @Produce		json
// @Param			cursor	query		string											false	"Cursor from meta.next_cursor"
// @Param			limit	query		int												false	"Page size"	minimum(1)	maximum(100)	default(20)
// @Success		200		{object}	api.ResponseBody[[]domain.OrganizationMembership]	"Organization page"
// @Failure		400		{object}	api.ResponseBody[any]							"Validation error (organizations.list.badRequest, organizations.invalidCursor)"
// @Failure		401		{object}	api.ResponseBody[any]							"Unauthorized"
// @Failure		500		{object}	api.ResponseBody[any]							"Internal server error"
// @Security		AccessToken
// @Router			/users/me/organizations [get]
func (c *OrganizationsController) ListMyOrganizations(w http.ResponseWriter, r *http.Request) {
	dto, err := parseListOrganizations(r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	page, err := c.organizationsService.ListForUser(r.Context(), actorFromRequest(r), dto)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	writeOrganizationsPage(w, page, dto.Limit, "organizations.list.success")
}

// @Summary		List all organizations
// @ID			listOrganizations
// @Description	Lists every organization, newest first. Requires the `access_token` cookie set by POST /auth/login and the admin role.
// @Tags			organizations
// @Produce		json
// @Param			cursor	query		string									false	"Cursor from meta.next_cursor"
// @Param			limit	query		int										false	"Page size"	minimum(1)	maximum(100)	default(20)
// @Success		200		{object}	api.ResponseBody[[]domain.Organization]	"Organization page"
// @Failure		400		{object}	api.ResponseBody[any]					"Validation error (organizations.list.badRequest, organizations.invalidCursor)"
// @Failure		401		{object}	api.ResponseBody[any]					"Unauthorized"
// @Failure		403		{object}	api.ResponseBody[any]					"Forbidden"
// @Failure		500		{object}	api.ResponseBody[any]					"Internal server error"
// @Security		AccessToken
// @Router			/organizations [get]
func (c *OrganizationsController) ListOrganizations(w http.ResponseWriter, r *http.Request) {
	dto, err := parseListOrganizations(r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	page, err := c.organizationsService.List(r.Context(), dto)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	writeOrganizationsPage(w, page, dto.Limit, "organizations.list.success")
}

// @Summary		Create an organization
// @ID			createOrganization
// @Description	Creates a shared organization with the caller as its owner. Requires the `access_token` cookie set by POST /auth/login.
// @Tags			organizations
// @Accept			json
// @Produce		json
// @Param			body	body		domain.CreateOrganizationDTO			true	"Organization data"
// @Success		201		{object}	api.ResponseBody[domain.Organization]	"Organization created"
// @Failure		400		{object}	api.ResponseBody[any]					"Validation error"
// @Failure		401		{object}	api.ResponseBody[any]					"Unauthorized"
// @Failure		404		{object}	api.ResponseBody[any]					"Account deleted (users.notFound)"
// @Failure		500		{object}	api.ResponseBody[any]					"Internal server error"
// @Security		AccessToken
// @Router			/organizations [post]
func (c *OrganizationsController) CreateOrganization(w http.ResponseWriter, r *http.Request) {
	dto, err := api.DecodeAndValidate[domain.CreateOrganizationDTO](r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	organization, err := c.organizationsService.Create(r.Context(), actorFromRequest(r), dto)
	audit := domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationCreate,
		ResourceType: domain.AuditResourceOrganization,
		Changes:      dto,
	}
	if organization != nil {
		audit.ResourceUUID = organization.UUID
	}
	auditResult(r, c.auditService, audit, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusCreated, api.ResponseBody[domain.Organization]{
		Data:    *organization,
		Message: "organizations.create.success",
	})
}

// @Summary		Get an organization
// @ID			getOrganization
// @Description	Requires the `access_token` cookie set by POST /auth/login and membership in the organization (admins see any organization).
// @Tags			organizations
// @Produce		json
// @Param			organizationUUID	path		string									true	"Organization UUID"
// @Success		200					{object}	api.ResponseBody[domain.Organization]	"Organization"
// @Failure		400					{object}	api.ResponseBody[any]					"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]					"Unauthorized"
// @Failure		404					{object}	api.ResponseBody[any]					"Not found, or not a member"
// @Failure		500					{object}	api.ResponseBody[any]					"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID} [get]
func (c *OrganizationsController) GetOrganization(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	organization, err := c.organizationsService.Get(r.Context(), actorFromRequest(r), organizationUUID)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[domain.Organization]{
		Data:    *organization,
		Message: "organizations.get.success",
	})
}

// @Summary		Update an organization
// @ID			updateOrganization
// @Description	Renames the organization, the personal one included. Requires the `access_token` cookie set by POST /auth/login and the owner role in the organization (or the admin role).
// @Tags			organizations
// @Accept			json
// @Produce		json
// @Param			organizationUUID	path		string									true	"Organization UUID"
// @Param			body				body		domain.UpdateOrganizationDTO			true	"Fields to update"
// @Success		200					{object}	api.ResponseBody[domain.Organization]	"Organization updated"
// @Failure		400					{object}	api.ResponseBody[any]					"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]					"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]					"Not an owner (organizations.forbidden)"
// @Failure		404					{object}	api.ResponseBody[any]					"Not found, or not a member"
// @Failure		500					{object}	api.ResponseBody[any]					"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID} [patch]
func (c *OrganizationsController) UpdateOrganization(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	dto, err := api.DecodeAndValidate[domain.UpdateOrganizationDTO](r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	organization, err := c.organizationsService.Update(r.Context(), actorFromRequest(r), organizationUUID, dto)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationUpdate,
		ResourceType: domain.AuditResourceOrganization,
		ResourceUUID: organizationUUID,
		Changes:      dto,
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[domain.Organization]{
		Data:    *organization,
		Message: "organizations.update.success",
	})
}

// @Summary		Delete an organization
// @ID			deleteOrganization
// @Description	Deletes a shared organization with its memberships. The personal organization is deleted only with the account. Requires the `access_token` cookie set by POST /auth/login, a recent step-up (POST /auth/step-up, then POST /auth/step-up/verify) and the owner role in the organization (or the admin role).
// @Tags			organizations
// @Produce		json
// @Param			organizationUUID	path	string	true	"Organization UUID"
// @Success		204					"Organization deleted"
// @Failure		400					{object}	api.ResponseBody[any]	"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]	"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]	"Not an owner (organizations.forbidden), or step-up required (auth.stepUp.required)"
// @Failure		404					{object}	api.ResponseBody[any]	"Not found, or not a member"
// @Failure		409					{object}	api.ResponseBody[any]	"Personal organization (organizations.personal.delete)"
// @Failure		500					{object}	api.ResponseBody[any]	"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID} [delete]
func (c *OrganizationsController) DeleteOrganization(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	err = c.organizationsService.Delete(r.Context(), actorFromRequest(r), organizationUUID)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationDelete,
		ResourceType: domain.AuditResourceOrganization,
		ResourceUUID: organizationUUID,
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// @Summary		List the members of an organization
// @ID			listOrganizationMembers
// @Description	Lists the members with their role, name and email, newest user first. Requires the `access_token` cookie set by POST /auth/login and membership in the organization (admins see any organization).
// @Tags			organizations
// @Produce		json
// @Param			organizationUUID	path		string												true	"Organization UUID"
// @Param			cursor				query		string												false	"Cursor from meta.next_cursor"
// @Param			limit				query		int													false	"Page size"	minimum(1)	maximum(100)	default(20)
// @Success		200					{object}	api.ResponseBody[[]domain.OrganizationMemberDetails]	"Member page"
// @Failure		400					{object}	api.ResponseBody[any]								"Validation error (organizations.members.list.badRequest, organizations.invalidCursor)"
// @Failure		401					{object}	api.ResponseBody[any]								"Unauthorized"
// @Failure		404					{object}	api.ResponseBody[any]								"Not found, or not a member"
// @Failure		500					{object}	api.ResponseBody[any]								"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID}/members [get]
func (c *OrganizationsController) ListOrganizationMembers(w http.ResponseWriter, r *http.Request) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	q := r.URL.Query()
	limit, err := parseLimit(q, defaultOrganizationsLimit, "organizations.members.list.badRequest")
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}
	dto := domain.ListOrganizationMembersDTO{Limit: limit}
	if v := q.Get("cursor"); v != "" {
		dto.Cursor = &v
	}

	page, err := c.organizationsService.ListMembers(r.Context(), actorFromRequest(r), organizationUUID, dto)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	writeOrganizationsPage(w, page, dto.Limit, "organizations.members.list.success")
}

// @Summary		Change the role of a member
// @ID			updateOrganizationMember
// @Description	Changes a member's role. Ownership is transferred by promoting another member to owner and then demoting yourself; the last owner cannot be demoted. Requires the `access_token` cookie set by POST /auth/login and the owner role in the organization (or the admin role).
// @Tags			organizations
// @Accept			json
// @Produce		json
// @Param			organizationUUID	path		string										true	"Organization UUID"
// @Param			userUUID			path		string										true	"Member user UUID"
// @Param			body				body		domain.UpdateOrganizationMemberDTO			true	"New role"
// @Success		200					{object}	api.ResponseBody[domain.OrganizationMember]	"Member updated"
// @Failure		400					{object}	api.ResponseBody[any]						"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]						"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]						"Not an owner (organizations.forbidden)"
// @Failure		404					{object}	api.ResponseBody[any]						"Organization or member not found"
// @Failure		409					{object}	api.ResponseBody[any]						"Last owner (organizations.members.lastOwner) or personal organization (organizations.personal.members)"
// @Failure		500					{object}	api.ResponseBody[any]						"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID}/members/{userUUID} [patch]
func (c *OrganizationsController) UpdateOrganizationMember(w http.ResponseWriter, r *http.Request) {
	organizationUUID, userUUID, err := organizationMemberPath(r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	dto, err := api.DecodeAndValidate[domain.UpdateOrganizationMemberDTO](r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	member, err := c.organizationsService.UpdateMemberRole(r.Context(), actorFromRequest(r), organizationUUID, userUUID, dto)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationMemberRoleChange,
		ResourceType: domain.AuditResourceOrganization,
		ResourceUUID: organizationUUID,
		Changes:      map[string]any{"user_uuid": userUUID, "role": dto.Role},
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[domain.OrganizationMember]{
		Data:    *member,
		Message: "organizations.members.update.success",
	})
}

// @Summary		Remove a member
// @ID			removeOrganizationMember
// @Description	Removes a member, or lets the caller leave the organization when userUUID is their own UUID. The last owner cannot leave or be removed. Requires the `access_token` cookie set by POST /auth/login and the owner role in the organization (or the admin role), except to leave.
// @Tags			organizations
// @Produce		json
// @Param			organizationUUID	path	string	true	"Organization UUID"
// @Param			userUUID			path	string	true	"Member user UUID"
// @Success		204					"Member removed"
// @Failure		400					{object}	api.ResponseBody[any]	"Validation error"
// @Failure		401					{object}	api.ResponseBody[any]	"Unauthorized"
// @Failure		403					{object}	api.ResponseBody[any]	"Not an owner (organizations.forbidden)"
// @Failure		404					{object}	api.ResponseBody[any]	"Organization or member not found"
// @Failure		409					{object}	api.ResponseBody[any]	"Last owner (organizations.members.lastOwner) or personal organization (organizations.personal.members)"
// @Failure		500					{object}	api.ResponseBody[any]	"Internal server error"
// @Security		AccessToken
// @Router			/organizations/{organizationUUID}/members/{userUUID} [delete]
func (c *OrganizationsController) RemoveOrganizationMember(w http.ResponseWriter, r *http.Request) {
	organizationUUID, userUUID, err := organizationMemberPath(r)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	err = c.organizationsService.RemoveMember(r.Context(), actorFromRequest(r), organizationUUID, userUUID)
	auditResult(r, c.auditService, domain.CreateAuditLogDTO{
		ActorUUID:    actorUUID(r),
		Action:       domain.AuditActionOrganizationMemberRemove,
		ResourceType: domain.AuditResourceOrganization,
		ResourceUUID: organizationUUID,
		Changes:      map[string]any{"user_uuid": userUUID},
	}, err)
	if err != nil {
		api.HandleError(r.Context(), w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func parseListOrganizations(r *http.Request) (domain.ListOrganizationsDTO, error) {
	q := r.URL.Query()
	limit, err := parseLimit(q, defaultOrganizationsLimit, "organizations.list.badRequest")
	if err != nil {
		return domain.ListOrganizationsDTO{}, err
	}
	dto := domain.ListOrganizationsDTO{Limit: limit}
	if v := q.Get("cursor"); v != "" {
		dto.Cursor = &v
	}
	return dto, nil
}

func organizationMemberPath(r *http.Request) (string, string, error) {
	organizationUUID, err := pathUUID(r, "organizationUUID", "organizations.invalidUUID")
	if err != nil {
		return "", "", err
	}
	userUUID, err := pathUUID(r, "userUUID", "users.invalidUserUUID")
	if err != nil {
		return "", "", err
	}
	return organizationUUID, userUUID, nil
}

func writeOrganizationsPage[T any](w http.ResponseWriter, page *domain.Page[T], limit int, message string) {
	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[[]T]{
		Data:    page.Items,
		Message: message,
		Meta: &api.ResponseMeta{
			Total:      page.Total,
			Limit:      limit,
			NextCursor: page.NextCursor,
		},
	})
}
