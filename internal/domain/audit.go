package domain

import "context"

type AuditLog struct {
	UUID          string  `json:"uuid"`
	ActorUUID     *string `json:"actor_uuid,omitempty" binding:"optional"`
	IPAddress     string  `json:"ip_address"`
	UserAgent     string  `json:"user_agent"`
	Action        string  `json:"action"`
	ResourceType  string  `json:"resource_type"`
	ResourceUUID  string  `json:"resource_uuid"`
	RequestUUID   string  `json:"request_uuid"`
	Changes       any     `json:"changes,omitempty" binding:"optional"`
	Status        string  `json:"status"`
	FailureReason *string `json:"failure_reason,omitempty" binding:"optional"`
	CreatedAt     string  `json:"created_at" format:"date-time"`
}

const (
	// Status
	AuditStatusSuccess = "SUCCESS"
	AuditStatusFailure = "FAILURE"

	// Actions
	AuditActionUserCreate                    = "USER_CREATE"
	AuditActionUserUpdate                    = "USER_UPDATE"
	AuditActionUserDelete                    = "USER_DELETE"
	AuditActionUserRoleChange                = "USER_ROLE_CHANGE"
	AuditActionLogin                         = "LOGIN"
	AuditActionOAuthLogin                    = "OAUTH_LOGIN"
	AuditActionLogout                        = "LOGOUT"
	AuditActionSignupRequest                 = "SIGNUP_REQUEST"
	AuditActionEmailChangeRequest            = "EMAIL_CHANGE_REQUEST"
	AuditActionEmailChange                   = "EMAIL_CHANGE"
	AuditActionEmailChangeRevert             = "EMAIL_CHANGE_REVERT"
	AuditActionOAuthLinkRevert               = "OAUTH_LINK_REVERT"
	AuditActionStepUpRequest                 = "STEP_UP_REQUEST"
	AuditActionStepUpVerify                  = "STEP_UP_VERIFY"
	AuditActionLogoutOthers                  = "LOGOUT_OTHERS"
	AuditActionPasswordResetRequest          = "PASSWORD_RESET_REQUEST"
	AuditActionPasswordReset                 = "PASSWORD_RESET"
	AuditActionPasswordChange                = "PASSWORD_CHANGE"
	AuditActionFeatureFlagCreate             = "FEATURE_FLAG_CREATE"
	AuditActionFeatureFlagUpdate             = "FEATURE_FLAG_UPDATE"
	AuditActionFeatureFlagDelete             = "FEATURE_FLAG_DELETE"
	AuditActionFeatureFlagUserAdd            = "FEATURE_FLAG_USER_ADD"
	AuditActionFeatureFlagUserRemove         = "FEATURE_FLAG_USER_REMOVE"
	AuditActionOrganizationCreate            = "ORGANIZATION_CREATE"
	AuditActionOrganizationUpdate            = "ORGANIZATION_UPDATE"
	AuditActionOrganizationDelete            = "ORGANIZATION_DELETE"
	AuditActionOrganizationMemberRoleChange  = "ORGANIZATION_MEMBER_ROLE_CHANGE"
	AuditActionOrganizationMemberRemove      = "ORGANIZATION_MEMBER_REMOVE"
	AuditActionOrganizationInvitationCreate  = "ORGANIZATION_INVITATION_CREATE"
	AuditActionOrganizationInvitationDelete  = "ORGANIZATION_INVITATION_DELETE"
	AuditActionOrganizationInvitationAccept  = "ORGANIZATION_INVITATION_ACCEPT"
	AuditActionOrganizationInvitationDecline = "ORGANIZATION_INVITATION_DECLINE"

	// Resources
	AuditResourceUser                   = "user"
	AuditResourceAuth                   = "auth"
	AuditResourceFeatureFlag            = "feature_flag"
	AuditResourceOrganization           = "organization"
	AuditResourceOrganizationInvitation = "organization_invitation"
)

type CreateAuditLogDTO struct {
	ActorUUID     *string
	IPAddress     string
	UserAgent     string
	Action        string
	ResourceType  string
	ResourceUUID  string
	RequestUUID   string
	Changes       any
	Status        string
	FailureReason *string
}

type ListAuditLogsDTO struct {
	Action       *string
	ResourceType *string
	Status       *string
	ActorUUID    *string
	Cursor       *string
	Limit        int
	StartDate    *int64
	EndDate      *int64
}

type AuditService interface {
	Log(ctx context.Context, dto CreateAuditLogDTO) error
	List(ctx context.Context, dto ListAuditLogsDTO) (*Page[AuditLog], error)
}

type AuditRepository interface {
	Create(ctx context.Context, log *AuditLog) error
	List(ctx context.Context, dto ListAuditLogsDTO) ([]AuditLog, int64, error)
}
