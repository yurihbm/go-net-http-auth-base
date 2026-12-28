package domain

import "context"

type OrganizationRole string

const (
	OrganizationRoleOwner  OrganizationRole = "owner"
	OrganizationRoleEditor OrganizationRole = "editor"
	OrganizationRoleViewer OrganizationRole = "viewer"
)

func (r OrganizationRole) IsValid() bool {
	switch r {
	case OrganizationRoleOwner, OrganizationRoleEditor, OrganizationRoleViewer:
		return true
	default:
		return false
	}
}

func (r OrganizationRole) CanEdit() bool {
	return r == OrganizationRoleOwner || r == OrganizationRoleEditor
}

func (r OrganizationRole) CanManage() bool {
	return r == OrganizationRoleOwner
}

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

// OrganizationMembership is an organization seen by one of its members, with
// the member's role.
type OrganizationMembership struct {
	Organization
	Role OrganizationRole `json:"role"`
}

type OrganizationMemberDetails struct {
	OrganizationMember
	Name  string `json:"name"`
	Email string `json:"email"`
}

// OrganizationAccess is what the actor may do in one organization: Role is
// empty when an admin acts in an organization they are not a member of.
type OrganizationAccess struct {
	OrganizationUUID string
	Role             OrganizationRole
	Admin            bool
}

func (a OrganizationAccess) CanEdit() bool {
	return a.Admin || a.Role.CanEdit()
}

func (a OrganizationAccess) CanManage() bool {
	return a.Admin || a.Role.CanManage()
}

type organizationAccessContextKey struct{}

// OrganizationMiddleware stores the access to the organization selected by the
// X-Organization-ID header; handlers of organization-scoped entities read it.
func ContextWithOrganizationAccess(ctx context.Context, access OrganizationAccess) context.Context {
	return context.WithValue(ctx, organizationAccessContextKey{}, access)
}

func OrganizationAccessFromContext(ctx context.Context) (OrganizationAccess, bool) {
	access, ok := ctx.Value(organizationAccessContextKey{}).(OrganizationAccess)
	return access, ok
}

type CreateOrganizationDTO struct {
	Name string `json:"name" validate:"required,min=3,max=100"`
}

type UpdateOrganizationDTO struct {
	Name *string `json:"name,omitempty" validate:"omitempty,min=3,max=100" binding:"optional"`
}

type UpdateOrganizationMemberDTO struct {
	Role OrganizationRole `json:"role" validate:"required,oneof=owner editor viewer"`
}

type ListOrganizationsDTO struct {
	Cursor *string
	Limit  int
}

type ListOrganizationMembersDTO struct {
	Cursor *string
	Limit  int
}

type OrganizationsRepository interface {
	CreateWithOwner(ctx context.Context, organization Organization, ownerUUID string) (*Organization, error)
	FindByUUID(ctx context.Context, organizationUUID string) (*Organization, error)
	LockByUUID(ctx context.Context, organizationUUID string) (*Organization, error)
	FindPersonalByOwner(ctx context.Context, userUUID string) (*Organization, error)
	Update(ctx context.Context, organizationUUID string, dto UpdateOrganizationDTO) (*Organization, error)
	Delete(ctx context.Context, organizationUUID string) error
	List(ctx context.Context, dto ListOrganizationsDTO) ([]Organization, int64, error)
	ListForUser(ctx context.Context, userUUID string, dto ListOrganizationsDTO) ([]OrganizationMembership, int64, error)
	AddMember(context.Context, OrganizationMember) (*OrganizationMember, error)
	FindMember(ctx context.Context, organizationUUID string, userUUID string) (*OrganizationMember, error)
	ListMembers(ctx context.Context, organizationUUID string, dto ListOrganizationMembersDTO) ([]OrganizationMemberDetails, int64, error)
	UpdateMemberRole(ctx context.Context, organizationUUID string, userUUID string, role OrganizationRole) (*OrganizationMember, error)
	RemoveMember(ctx context.Context, organizationUUID string, userUUID string) error
	CountOwners(ctx context.Context, organizationUUID string) (int64, error)
	// LockSharedByMember locks, until the transaction ends, the shared
	// organizations the user is a member of.
	LockSharedByMember(ctx context.Context, userUUID string) error
	IsSoleOwnerWithMembers(ctx context.Context, userUUID string) (bool, error)
	DeleteSharedWithOnlyMember(ctx context.Context, userUUID string) error
}

type OrganizationsService interface {
	Create(ctx context.Context, actor Actor, dto CreateOrganizationDTO) (*Organization, error)
	Get(ctx context.Context, actor Actor, organizationUUID string) (*Organization, error)
	Update(ctx context.Context, actor Actor, organizationUUID string, dto UpdateOrganizationDTO) (*Organization, error)
	Delete(ctx context.Context, actor Actor, organizationUUID string) error
	List(ctx context.Context, dto ListOrganizationsDTO) (*Page[Organization], error)
	ListForUser(ctx context.Context, actor Actor, dto ListOrganizationsDTO) (*Page[OrganizationMembership], error)
	ListMembers(ctx context.Context, actor Actor, organizationUUID string, dto ListOrganizationMembersDTO) (*Page[OrganizationMemberDetails], error)
	UpdateMemberRole(ctx context.Context, actor Actor, organizationUUID string, userUUID string, dto UpdateOrganizationMemberDTO) (*OrganizationMember, error)
	RemoveMember(ctx context.Context, actor Actor, organizationUUID string, userUUID string) error
	ResolveAccess(ctx context.Context, actor Actor, organizationUUID string) (*OrganizationAccess, error)
}
