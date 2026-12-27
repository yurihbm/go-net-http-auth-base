package repositories

import (
	"context"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/postgres"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

type OrganizationsPostgresRepository struct {
	q *postgres.Queries
}

var _ domain.OrganizationsRepository = (*OrganizationsPostgresRepository)(nil)

func NewOrganizationsPostgresRepository(db postgres.DBTX) domain.OrganizationsRepository {
	return &OrganizationsPostgresRepository{
		q: postgres.New(db),
	}
}

func (r *OrganizationsPostgresRepository) CreateWithOwner(ctx context.Context, organization domain.Organization, ownerUUIDStr string) (*domain.Organization, error) {
	ownerUUID, err := parseOrganizationsUserUUID(ownerUUIDStr)
	if err != nil {
		return nil, err
	}

	var personalOwner pgtype.UUID
	if organization.PersonalOwnerUUID != "" {
		parsed, err := parseOrganizationsUserUUID(organization.PersonalOwnerUUID)
		if err != nil {
			return nil, err
		}
		personalOwner = *parsed
	}

	created, err := r.q.CreateOrganizationWithOwner(ctx, postgres.CreateOrganizationWithOwnerParams{
		Name:              organization.Name,
		PersonalOwnerUuid: personalOwner,
		OwnerUuid:         *ownerUUID,
	})
	if err != nil {
		if conflictErr := isConflictError(err, "organizations.personal.conflict"); conflictErr != nil {
			return nil, conflictErr
		}
		if fkErr := isForeignKeyViolationError(err, "users.notFound"); fkErr != nil {
			return nil, fkErr
		}
		if isInsufficientPrivilegeError(err) {
			return nil, domain.NewForbiddenError("organizations.forbidden")
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganization(created)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) FindPersonalByOwner(ctx context.Context, userUUID string) (*domain.Organization, error) {
	owner, err := parseOrganizationsUserUUID(userUUID)
	if err != nil {
		return nil, err
	}

	organization, err := r.q.GetPersonalOrganizationByOwner(ctx, *owner)
	if err != nil {
		if noRowsErr := isNoRowsError(err, "organizations.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganization(organization)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) AddMember(ctx context.Context, member domain.OrganizationMember) (*domain.OrganizationMember, error) {
	organizationUUID, err := parseOrganizationUUID(member.OrganizationUUID)
	if err != nil {
		return nil, err
	}
	userUUID, err := parseOrganizationsUserUUID(member.UserUUID)
	if err != nil {
		return nil, err
	}

	created, err := r.q.AddOrganizationMember(ctx, postgres.AddOrganizationMemberParams{
		OrganizationUuid: *organizationUUID,
		UserUuid:         *userUUID,
		Role:             postgres.OrganizationRole(member.Role),
	})
	if err != nil {
		if conflictErr := isConflictError(err, "organizations.members.conflict"); conflictErr != nil {
			return nil, conflictErr
		}
		if fkErr := isForeignKeyViolationError(err, "organizations.notFound"); fkErr != nil {
			return nil, fkErr
		}
		if isInsufficientPrivilegeError(err) {
			return nil, domain.NewNotFoundError("organizations.notFound")
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganizationMember(created)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) FindMember(ctx context.Context, organizationUUIDStr string, userUUIDStr string) (*domain.OrganizationMember, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return nil, err
	}
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return nil, err
	}

	member, err := r.q.GetOrganizationMember(ctx, postgres.GetOrganizationMemberParams{
		OrganizationUuid: *organizationUUID,
		UserUuid:         *userUUID,
	})
	if err != nil {
		if noRowsErr := isNoRowsError(err, "organizations.members.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganizationMember(member)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) LockSharedByMember(ctx context.Context, userUUIDStr string) error {
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return err
	}

	if err := r.q.LockSharedOrganizationsByMember(ctx, *userUUID); err != nil {
		return domain.NewInternalServerError("organizations.internalServerError", err)
	}
	return nil
}

func (r *OrganizationsPostgresRepository) IsSoleOwnerWithMembers(ctx context.Context, userUUIDStr string) (bool, error) {
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return false, err
	}

	soleOwner, err := r.q.IsSoleOwnerOfOrganizationWithMembers(ctx, *userUUID)
	if err != nil {
		return false, domain.NewInternalServerError("organizations.internalServerError", err)
	}
	return soleOwner, nil
}

func (r *OrganizationsPostgresRepository) DeleteSharedWithOnlyMember(ctx context.Context, userUUIDStr string) error {
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return err
	}

	if err := r.q.DeleteSharedOrganizationsWithOnlyMember(ctx, *userUUID); err != nil {
		return domain.NewInternalServerError("organizations.internalServerError", err)
	}
	return nil
}

func (r *OrganizationsPostgresRepository) FindByUUID(ctx context.Context, organizationUUIDStr string) (*domain.Organization, error) {
	return r.findOrganization(ctx, organizationUUIDStr, r.q.GetOrganizationByUUID)
}

func (r *OrganizationsPostgresRepository) LockByUUID(ctx context.Context, organizationUUIDStr string) (*domain.Organization, error) {
	return r.findOrganization(ctx, organizationUUIDStr, r.q.LockOrganizationByUUID)
}

func (r *OrganizationsPostgresRepository) findOrganization(ctx context.Context, organizationUUIDStr string, query func(context.Context, pgtype.UUID) (postgres.Organization, error)) (*domain.Organization, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return nil, err
	}

	organization, err := query(ctx, *organizationUUID)
	if err != nil {
		if noRowsErr := isNoRowsError(err, "organizations.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganization(organization)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) Update(ctx context.Context, organizationUUIDStr string, dto domain.UpdateOrganizationDTO) (*domain.Organization, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return nil, err
	}

	var name pgtype.Text
	if dto.Name != nil {
		name = pgtype.Text{String: *dto.Name, Valid: true}
	}

	updated, err := r.q.UpdateOrganization(ctx, postgres.UpdateOrganizationParams{
		Uuid: *organizationUUID,
		Name: name,
	})
	if err != nil {
		if noRowsErr := isNoRowsError(err, "organizations.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganization(updated)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) Delete(ctx context.Context, organizationUUIDStr string) error {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return err
	}

	deleted, err := r.q.DeleteOrganization(ctx, *organizationUUID)
	if err != nil {
		return domain.NewInternalServerError("organizations.internalServerError", err)
	}
	if deleted == 0 {
		return domain.NewNotFoundError("organizations.notFound")
	}
	return nil
}

func (r *OrganizationsPostgresRepository) List(ctx context.Context, dto domain.ListOrganizationsDTO) ([]domain.Organization, int64, error) {
	cursor, err := parseOrganizationsCursor(dto.Cursor)
	if err != nil {
		return nil, 0, err
	}

	total, err := r.q.CountOrganizations(ctx)
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	rows, err := r.q.ListOrganizations(ctx, postgres.ListOrganizationsParams{
		Cursor:   cursor,
		PageSize: int64(dto.Limit),
	})
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	organizations := make([]domain.Organization, 0, len(rows))
	for _, row := range rows {
		organizations = append(organizations, toDomainOrganization(row))
	}
	return organizations, total, nil
}

func (r *OrganizationsPostgresRepository) ListForUser(ctx context.Context, userUUIDStr string, dto domain.ListOrganizationsDTO) ([]domain.OrganizationMembership, int64, error) {
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return nil, 0, err
	}
	cursor, err := parseOrganizationsCursor(dto.Cursor)
	if err != nil {
		return nil, 0, err
	}

	total, err := r.q.CountOrganizationsForUser(ctx, *userUUID)
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	rows, err := r.q.ListOrganizationsForUser(ctx, postgres.ListOrganizationsForUserParams{
		UserUuid: *userUUID,
		Cursor:   cursor,
		PageSize: int64(dto.Limit),
	})
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	memberships := make([]domain.OrganizationMembership, 0, len(rows))
	for _, row := range rows {
		memberships = append(memberships, domain.OrganizationMembership{
			Organization: toDomainOrganization(row.Organization),
			Role:         domain.OrganizationRole(row.Role),
		})
	}
	return memberships, total, nil
}

func (r *OrganizationsPostgresRepository) ListMembers(ctx context.Context, organizationUUIDStr string, dto domain.ListOrganizationMembersDTO) ([]domain.OrganizationMemberDetails, int64, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return nil, 0, err
	}
	cursor, err := parseOrganizationsCursor(dto.Cursor)
	if err != nil {
		return nil, 0, err
	}

	total, err := r.q.CountOrganizationMembers(ctx, *organizationUUID)
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	rows, err := r.q.ListOrganizationMembers(ctx, postgres.ListOrganizationMembersParams{
		OrganizationUuid: *organizationUUID,
		Cursor:           cursor,
		PageSize:         int64(dto.Limit),
	})
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	members := make([]domain.OrganizationMemberDetails, 0, len(rows))
	for _, row := range rows {
		members = append(members, domain.OrganizationMemberDetails{
			OrganizationMember: toDomainOrganizationMember(row.OrganizationMember),
			Name:               row.Name,
			Email:              row.Email,
		})
	}
	return members, total, nil
}

func (r *OrganizationsPostgresRepository) UpdateMemberRole(ctx context.Context, organizationUUIDStr string, userUUIDStr string, role domain.OrganizationRole) (*domain.OrganizationMember, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return nil, err
	}
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return nil, err
	}

	updated, err := r.q.UpdateOrganizationMemberRole(ctx, postgres.UpdateOrganizationMemberRoleParams{
		OrganizationUuid: *organizationUUID,
		UserUuid:         *userUUID,
		Role:             postgres.OrganizationRole(role),
	})
	if err != nil {
		if noRowsErr := isNoRowsError(err, "organizations.members.notFound"); noRowsErr != nil {
			return nil, noRowsErr
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganizationMember(updated)
	return &result, nil
}

func (r *OrganizationsPostgresRepository) RemoveMember(ctx context.Context, organizationUUIDStr string, userUUIDStr string) error {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return err
	}
	userUUID, err := parseOrganizationsUserUUID(userUUIDStr)
	if err != nil {
		return err
	}

	removed, err := r.q.RemoveOrganizationMember(ctx, postgres.RemoveOrganizationMemberParams{
		OrganizationUuid: *organizationUUID,
		UserUuid:         *userUUID,
	})
	if err != nil {
		return domain.NewInternalServerError("organizations.internalServerError", err)
	}
	if removed == 0 {
		return domain.NewNotFoundError("organizations.members.notFound")
	}
	return nil
}

func (r *OrganizationsPostgresRepository) CountOwners(ctx context.Context, organizationUUIDStr string) (int64, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return 0, err
	}

	owners, err := r.q.CountOrganizationOwners(ctx, *organizationUUID)
	if err != nil {
		return 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}
	return owners, nil
}

func toDomainOrganization(organization postgres.Organization) domain.Organization {
	result := domain.Organization{
		UUID:      uuid.UUID(organization.Uuid.Bytes).String(),
		Name:      organization.Name,
		CreatedAt: organization.CreatedAt.Time.Unix(),
		UpdatedAt: organization.UpdatedAt.Time.Unix(),
	}
	if organization.PersonalOwnerUuid.Valid {
		result.PersonalOwnerUUID = uuid.UUID(organization.PersonalOwnerUuid.Bytes).String()
		result.Personal = true
	}
	return result
}

func toDomainOrganizationMember(member postgres.OrganizationMember) domain.OrganizationMember {
	return domain.OrganizationMember{
		OrganizationUUID: uuid.UUID(member.OrganizationUuid.Bytes).String(),
		UserUUID:         uuid.UUID(member.UserUuid.Bytes).String(),
		Role:             domain.OrganizationRole(member.Role),
		CreatedAt:        member.CreatedAt.Time.Unix(),
		UpdatedAt:        member.UpdatedAt.Time.Unix(),
	}
}

func parseOrganizationUUID(uuidStr string) (*pgtype.UUID, error) {
	return parseUUID(uuidStr, "organizations.invalidUUID")
}

func parseOrganizationsUserUUID(uuidStr string) (*pgtype.UUID, error) {
	return parseUUID(uuidStr, "users.invalidUserUUID")
}

func parseOrganizationsCursor(cursor *string) (pgtype.UUID, error) {
	if cursor == nil {
		return pgtype.UUID{}, nil
	}
	parsed, err := parseUUID(*cursor, "organizations.invalidCursor")
	if err != nil {
		return pgtype.UUID{}, err
	}
	return *parsed, nil
}
