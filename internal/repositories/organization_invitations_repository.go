package repositories

import (
	"context"
	"time"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/postgres"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

type OrganizationInvitationsPostgresRepository struct {
	q *postgres.Queries
}

var _ domain.OrganizationInvitationsRepository = (*OrganizationInvitationsPostgresRepository)(nil)

func NewOrganizationInvitationsPostgresRepository(db postgres.DBTX) domain.OrganizationInvitationsRepository {
	return &OrganizationInvitationsPostgresRepository{
		q: postgres.New(db),
	}
}

func (r *OrganizationInvitationsPostgresRepository) Upsert(ctx context.Context, invitation domain.OrganizationInvitation) (*domain.OrganizationInvitation, error) {
	organizationUUID, err := parseOrganizationUUID(invitation.OrganizationUUID)
	if err != nil {
		return nil, err
	}
	invitedBy, err := parseOrganizationsUserUUID(invitation.InvitedByUUID)
	if err != nil {
		return nil, err
	}

	upserted, err := r.q.UpsertOrganizationInvitation(ctx, postgres.UpsertOrganizationInvitationParams{
		OrganizationUuid: *organizationUUID,
		Email:            invitation.Email,
		Role:             postgres.OrganizationRole(invitation.Role),
		InvitedByUuid:    *invitedBy,
		ExpiresAt:        pgtype.Timestamptz{Time: time.Unix(invitation.ExpiresAt, 0), Valid: true},
	})
	if err != nil {
		if fkErr := isForeignKeyViolationError(err, "organizations.notFound"); fkErr != nil {
			return nil, fkErr
		}
		if isInsufficientPrivilegeError(err) {
			return nil, domain.NewNotFoundError("organizations.notFound")
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganizationInvitation(upserted)
	return &result, nil
}

func (r *OrganizationInvitationsPostgresRepository) List(ctx context.Context, organizationUUIDStr string, dto domain.ListOrganizationInvitationsDTO) ([]domain.OrganizationInvitation, int64, error) {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return nil, 0, err
	}
	cursor, err := parseOrganizationsCursor(dto.Cursor)
	if err != nil {
		return nil, 0, err
	}

	total, err := r.q.CountOrganizationInvitations(ctx, *organizationUUID)
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	rows, err := r.q.ListOrganizationInvitations(ctx, postgres.ListOrganizationInvitationsParams{
		OrganizationUuid: *organizationUUID,
		Cursor:           cursor,
		PageSize:         int64(dto.Limit),
	})
	if err != nil {
		return nil, 0, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	invitations := make([]domain.OrganizationInvitation, 0, len(rows))
	for _, row := range rows {
		invitations = append(invitations, toDomainOrganizationInvitation(row))
	}
	return invitations, total, nil
}

func (r *OrganizationInvitationsPostgresRepository) Delete(ctx context.Context, organizationUUIDStr string, invitationUUIDStr string) error {
	organizationUUID, err := parseOrganizationUUID(organizationUUIDStr)
	if err != nil {
		return err
	}
	invitationUUID, err := parseInvitationUUID(invitationUUIDStr)
	if err != nil {
		return err
	}

	deleted, err := r.q.DeleteOrganizationInvitation(ctx, postgres.DeleteOrganizationInvitationParams{
		Uuid:             *invitationUUID,
		OrganizationUuid: *organizationUUID,
	})
	if err != nil {
		return domain.NewInternalServerError("organizations.internalServerError", err)
	}
	if deleted == 0 {
		return domain.NewNotFoundError("organizations.invitations.notFound")
	}
	return nil
}

func (r *OrganizationInvitationsPostgresRepository) ListForCurrentUser(ctx context.Context) ([]domain.OrganizationInvitationDetails, error) {
	rows, err := r.q.ListMyOrganizationInvitations(ctx)
	if err != nil {
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	invitations := make([]domain.OrganizationInvitationDetails, 0, len(rows))
	for _, row := range rows {
		invitations = append(invitations, domain.OrganizationInvitationDetails{
			OrganizationInvitation: toDomainOrganizationInvitation(postgres.OrganizationInvitation{
				Uuid:             row.Uuid,
				OrganizationUuid: row.OrganizationUuid,
				Email:            row.Email,
				Role:             row.Role,
				InvitedByUuid:    row.InvitedByUuid,
				ExpiresAt:        row.ExpiresAt,
				CreatedAt:        row.CreatedAt,
			}),
			OrganizationName: row.OrganizationName,
		})
	}
	return invitations, nil
}

func (r *OrganizationInvitationsPostgresRepository) Accept(ctx context.Context, invitationUUIDStr string) (*domain.OrganizationMember, error) {
	invitationUUID, err := parseInvitationUUID(invitationUUIDStr)
	if err != nil {
		return nil, err
	}

	member, err := r.q.AcceptOrganizationInvitation(ctx, *invitationUUID)
	if err != nil {
		if isNoDataFoundError(err) {
			return nil, domain.NewNotFoundError("organizations.invitations.notFound")
		}
		if conflictErr := isConflictError(err, "organizations.members.conflict"); conflictErr != nil {
			return nil, conflictErr
		}
		// The account (or the organization) was deleted while accepting.
		if fkErr := isForeignKeyViolationError(err, "organizations.invitations.notFound"); fkErr != nil {
			return nil, fkErr
		}
		return nil, domain.NewInternalServerError("organizations.internalServerError", err)
	}

	result := toDomainOrganizationMember(member)
	return &result, nil
}

func (r *OrganizationInvitationsPostgresRepository) Decline(ctx context.Context, invitationUUIDStr string) error {
	invitationUUID, err := parseInvitationUUID(invitationUUIDStr)
	if err != nil {
		return err
	}

	declined, err := r.q.DeclineOrganizationInvitation(ctx, *invitationUUID)
	if err != nil {
		return domain.NewInternalServerError("organizations.internalServerError", err)
	}
	if declined == 0 {
		return domain.NewNotFoundError("organizations.invitations.notFound")
	}
	return nil
}

func toDomainOrganizationInvitation(invitation postgres.OrganizationInvitation) domain.OrganizationInvitation {
	result := domain.OrganizationInvitation{
		UUID:             uuid.UUID(invitation.Uuid.Bytes).String(),
		OrganizationUUID: uuid.UUID(invitation.OrganizationUuid.Bytes).String(),
		Email:            invitation.Email,
		Role:             domain.OrganizationRole(invitation.Role),
		ExpiresAt:        invitation.ExpiresAt.Time.Unix(),
		CreatedAt:        invitation.CreatedAt.Time.Unix(),
	}
	if invitation.InvitedByUuid.Valid {
		result.InvitedByUUID = uuid.UUID(invitation.InvitedByUuid.Bytes).String()
	}
	return result
}

func parseInvitationUUID(uuidStr string) (*pgtype.UUID, error) {
	return parseUUID(uuidStr, "organizations.invitations.invalidUUID")
}
