package services

import (
	"context"
	"time"

	"go-net-http-auth-base/internal/domain"
)

// The send limit of invitations has its own key per address, so an invitation
// never delays the sign-up code the invitee asks for right after it.
const organizationInvitationSendKeyPrefix = "organization-invitation:"

type organizationInvitationsService struct {
	repository    domain.OrganizationInvitationsRepository
	organizations domain.OrganizationsService
	limiter       domain.EmailSendLimiter
	emails        domain.EmailVerificationService
	now           func() time.Time
}

var _ domain.OrganizationInvitationsService = (*organizationInvitationsService)(nil)

func NewOrganizationInvitationsService(
	repository domain.OrganizationInvitationsRepository,
	organizations domain.OrganizationsService,
	limiter domain.EmailSendLimiter,
	emails domain.EmailVerificationService,
	now func() time.Time,
) domain.OrganizationInvitationsService {
	return &organizationInvitationsService{
		repository:    repository,
		organizations: organizations,
		limiter:       limiter,
		emails:        emails,
		now:           now,
	}
}

func (s *organizationInvitationsService) Create(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.CreateOrganizationInvitationDTO) (*domain.OrganizationInvitation, error) {
	if err := s.ensureCanManage(ctx, actor, organizationUUID); err != nil {
		return nil, err
	}

	organization, err := s.organizations.Get(ctx, actor, organizationUUID)
	if err != nil {
		return nil, err
	}
	if organization.Personal {
		return nil, domain.NewConflictError("organizations.personal.members")
	}

	email := normalizeEmail(dto.Email)
	if err := s.limiter.ReserveSend(ctx, organizationInvitationSendKeyPrefix+email, domain.EmailSendCooldown, domain.EmailSendWindow, domain.EmailMaxSendsPerWindow); err != nil {
		return nil, err
	}

	invitation, err := s.repository.Upsert(ctx, domain.OrganizationInvitation{
		OrganizationUUID: organizationUUID,
		Email:            email,
		Role:             dto.Role,
		InvitedByUUID:    actor.UUID,
		ExpiresAt:        s.now().Add(domain.OrganizationInvitationTTL).Unix(),
	})
	if err != nil {
		return nil, err
	}

	err = sendOrRollback(ctx, "organizations.invitations.sendFailed",
		func() error { return s.emails.SendOrganizationInvitation(ctx, email, organization.Name) },
		func() error { return s.repository.Delete(ctx, organizationUUID, invitation.UUID) },
	)
	if err != nil {
		return nil, err
	}
	return invitation, nil
}

func (s *organizationInvitationsService) List(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.ListOrganizationInvitationsDTO) (*domain.Page[domain.OrganizationInvitation], error) {
	if err := s.ensureCanManage(ctx, actor, organizationUUID); err != nil {
		return nil, err
	}

	limit := dto.Limit
	dto.Limit++
	invitations, total, err := s.repository.List(ctx, organizationUUID, dto)
	if err != nil {
		return nil, err
	}

	return domain.NewPage(invitations, total, limit, func(i domain.OrganizationInvitation) string { return i.UUID }), nil
}

func (s *organizationInvitationsService) Delete(ctx context.Context, actor domain.Actor, organizationUUID string, invitationUUID string) error {
	if err := s.ensureCanManage(ctx, actor, organizationUUID); err != nil {
		return err
	}
	return s.repository.Delete(ctx, organizationUUID, invitationUUID)
}

func (s *organizationInvitationsService) ListMine(ctx context.Context) ([]domain.OrganizationInvitationDetails, error) {
	return s.repository.ListForCurrentUser(ctx)
}

func (s *organizationInvitationsService) Accept(ctx context.Context, invitationUUID string) (*domain.OrganizationMember, error) {
	return s.repository.Accept(ctx, invitationUUID)
}

func (s *organizationInvitationsService) Decline(ctx context.Context, invitationUUID string) error {
	return s.repository.Decline(ctx, invitationUUID)
}

func (s *organizationInvitationsService) ensureCanManage(ctx context.Context, actor domain.Actor, organizationUUID string) error {
	access, err := s.organizations.ResolveAccess(ctx, actor, organizationUUID)
	if err != nil {
		return err
	}
	if !access.CanManage() {
		return domain.NewForbiddenError("organizations.forbidden")
	}
	return nil
}
