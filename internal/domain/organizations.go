package domain

import "context"

type OrganizationRole string

const (
	OrganizationRoleOwner  OrganizationRole = "owner"
	OrganizationRoleEditor OrganizationRole = "editor"
	OrganizationRoleViewer OrganizationRole = "viewer"
)

type Organization struct {
	UUID              string `json:"uuid"`
	Name              string `json:"name"`
	PersonalOwnerUUID string `json:"-"`
	Personal          bool   `json:"personal"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

type OrganizationMember struct {
	OrganizationUUID string           `json:"organization_uuid"`
	UserUUID         string           `json:"user_uuid"`
	Role             OrganizationRole `json:"role"`
	CreatedAt        int64            `json:"created_at"`
	UpdatedAt        int64            `json:"updated_at"`
}

type OrganizationsRepository interface {
	CreateWithOwner(ctx context.Context, organization Organization, ownerUUID string) (*Organization, error)
	FindPersonalByOwner(ctx context.Context, userUUID string) (*Organization, error)
	AddMember(context.Context, OrganizationMember) (*OrganizationMember, error)
	FindMember(ctx context.Context, organizationUUID string, userUUID string) (*OrganizationMember, error)
	IsSoleOwnerWithMembers(ctx context.Context, userUUID string) (bool, error)
	DeleteSharedWithOnlyMember(ctx context.Context, userUUID string) error
}
