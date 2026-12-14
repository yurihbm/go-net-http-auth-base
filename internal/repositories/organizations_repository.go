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
