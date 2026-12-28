package domain

import (
	"context"
	"time"
)

const OrganizationInvitationTTL = 7 * 24 * time.Hour

type OrganizationInvitation struct {
	UUID             string           `json:"uuid"`
	OrganizationUUID string           `json:"organization_uuid"`
	Email            string           `json:"email"`
	Role             OrganizationRole `json:"role"`
	InvitedByUUID    string           `json:"invited_by_uuid,omitempty" binding:"optional"`
	ExpiresAt        int64            `json:"expires_at"`
	CreatedAt        int64            `json:"created_at"`
}

// OrganizationInvitationDetails is an invitation seen by the invitee, who cannot
// read the organization before accepting.
type OrganizationInvitationDetails struct {
	OrganizationInvitation
	OrganizationName string `json:"organization_name"`
}

type CreateOrganizationInvitationDTO struct {
	Email string           `json:"email" validate:"required,email"`
	Role  OrganizationRole `json:"role"  validate:"required,oneof=editor viewer"`
}

type ListOrganizationInvitationsDTO struct {
	Cursor *string
	Limit  int
}

type OrganizationInvitationsRepository interface {
	Upsert(ctx context.Context, invitation OrganizationInvitation) (*OrganizationInvitation, error)
	List(ctx context.Context, organizationUUID string, dto ListOrganizationInvitationsDTO) ([]OrganizationInvitation, int64, error)
	Delete(ctx context.Context, organizationUUID string, invitationUUID string) error
	ListForCurrentUser(ctx context.Context) ([]OrganizationInvitationDetails, error)
	Accept(ctx context.Context, invitationUUID string) (*OrganizationMember, error)
	Decline(ctx context.Context, invitationUUID string) error
}

type OrganizationInvitationsService interface {
	Create(ctx context.Context, actor Actor, organizationUUID string, dto CreateOrganizationInvitationDTO) (*OrganizationInvitation, error)
	List(ctx context.Context, actor Actor, organizationUUID string, dto ListOrganizationInvitationsDTO) (*Page[OrganizationInvitation], error)
	Delete(ctx context.Context, actor Actor, organizationUUID string, invitationUUID string) error
	ListMine(ctx context.Context) ([]OrganizationInvitationDetails, error)
	Accept(ctx context.Context, invitationUUID string) (*OrganizationMember, error)
	Decline(ctx context.Context, invitationUUID string) error
}
