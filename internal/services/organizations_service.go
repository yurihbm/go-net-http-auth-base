package services

import (
	"context"
	"errors"

	"go-net-http-auth-base/internal/domain"
)

type organizationsService struct {
	repository domain.OrganizationsRepository
	transactor domain.Transactor
}

var _ domain.OrganizationsService = (*organizationsService)(nil)

func NewOrganizationsService(repository domain.OrganizationsRepository, transactor domain.Transactor) domain.OrganizationsService {
	return &organizationsService{repository: repository, transactor: transactor}
}

func (s *organizationsService) Create(ctx context.Context, actor domain.Actor, dto domain.CreateOrganizationDTO) (*domain.Organization, error) {
	return s.repository.CreateWithOwner(ctx, domain.Organization{Name: dto.Name}, actor.UUID)
}

func (s *organizationsService) Get(ctx context.Context, actor domain.Actor, organizationUUID string) (*domain.Organization, error) {
	return s.repository.FindByUUID(ctx, organizationUUID)
}

func (s *organizationsService) Update(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.UpdateOrganizationDTO) (*domain.Organization, error) {
	if err := s.ensureCanManage(ctx, actor, organizationUUID); err != nil {
		return nil, err
	}
	return s.repository.Update(ctx, organizationUUID, dto)
}

func (s *organizationsService) Delete(ctx context.Context, actor domain.Actor, organizationUUID string) error {
	if err := s.ensureCanManage(ctx, actor, organizationUUID); err != nil {
		return err
	}

	organization, err := s.repository.FindByUUID(ctx, organizationUUID)
	if err != nil {
		return err
	}
	if organization.Personal {
		return domain.NewConflictError("organizations.personal.delete")
	}

	return s.repository.Delete(ctx, organizationUUID)
}

func (s *organizationsService) List(ctx context.Context, dto domain.ListOrganizationsDTO) (*domain.Page[domain.Organization], error) {
	limit := dto.Limit
	dto.Limit++
	organizations, total, err := s.repository.List(ctx, dto)
	if err != nil {
		return nil, err
	}

	return domain.NewPage(organizations, total, limit, func(o domain.Organization) string { return o.UUID }), nil
}

func (s *organizationsService) ListForUser(ctx context.Context, actor domain.Actor, dto domain.ListOrganizationsDTO) (*domain.Page[domain.OrganizationMembership], error) {
	limit := dto.Limit
	dto.Limit++
	memberships, total, err := s.repository.ListForUser(ctx, actor.UUID, dto)
	if err != nil {
		return nil, err
	}

	return domain.NewPage(memberships, total, limit, func(m domain.OrganizationMembership) string { return m.UUID }), nil
}

func (s *organizationsService) ListMembers(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.ListOrganizationMembersDTO) (*domain.Page[domain.OrganizationMemberDetails], error) {
	if _, err := s.ResolveAccess(ctx, actor, organizationUUID); err != nil {
		return nil, err
	}

	limit := dto.Limit
	dto.Limit++
	members, total, err := s.repository.ListMembers(ctx, organizationUUID, dto)
	if err != nil {
		return nil, err
	}

	return domain.NewPage(members, total, limit, func(m domain.OrganizationMemberDetails) string { return m.UserUUID }), nil
}

func (s *organizationsService) UpdateMemberRole(ctx context.Context, actor domain.Actor, organizationUUID string, userUUID string, dto domain.UpdateOrganizationMemberDTO) (*domain.OrganizationMember, error) {
	if err := s.ensureCanManage(ctx, actor, organizationUUID); err != nil {
		return nil, err
	}

	var updated *domain.OrganizationMember
	err := s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		target, err := s.lockedMember(ctx, organizationUUID, userUUID)
		if err != nil {
			return err
		}
		if target.Role == domain.OrganizationRoleOwner && dto.Role != domain.OrganizationRoleOwner {
			if err := s.ensureAnotherOwner(ctx, organizationUUID); err != nil {
				return err
			}
		}

		updated, err = s.repository.UpdateMemberRole(ctx, organizationUUID, userUUID, dto.Role)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *organizationsService) RemoveMember(ctx context.Context, actor domain.Actor, organizationUUID string, userUUID string) error {
	access, err := s.ResolveAccess(ctx, actor, organizationUUID)
	if err != nil {
		return err
	}
	if !access.CanManage() && actor.UUID != userUUID {
		return domain.NewForbiddenError("organizations.forbidden")
	}

	return s.transactor.WithinTx(ctx, func(ctx context.Context) error {
		target, err := s.lockedMember(ctx, organizationUUID, userUUID)
		if err != nil {
			return err
		}
		if target.Role == domain.OrganizationRoleOwner {
			if err := s.ensureAnotherOwner(ctx, organizationUUID); err != nil {
				return err
			}
		}

		return s.repository.RemoveMember(ctx, organizationUUID, userUUID)
	})
}

// ResolveAccess returns the actor's access to an organization, the personal
// one when organizationUUID is empty. A non-member gets organizations.notFound,
// so the response does not reveal whether the organization exists; an admin
// gets access to any organization that exists.
func (s *organizationsService) ResolveAccess(ctx context.Context, actor domain.Actor, organizationUUID string) (*domain.OrganizationAccess, error) {
	admin := actor.Role == domain.RoleAdmin

	if organizationUUID == "" {
		personal, err := s.repository.FindPersonalByOwner(ctx, actor.UUID)
		if err != nil {
			return nil, err
		}
		return &domain.OrganizationAccess{OrganizationUUID: personal.UUID, Role: domain.OrganizationRoleOwner, Admin: admin}, nil
	}

	member, err := s.repository.FindMember(ctx, organizationUUID, actor.UUID)
	if err == nil {
		return &domain.OrganizationAccess{OrganizationUUID: organizationUUID, Role: member.Role, Admin: admin}, nil
	}

	if _, ok := errors.AsType[*domain.NotFoundError](err); !ok {
		return nil, err
	}
	if !admin {
		return nil, domain.NewNotFoundError("organizations.notFound")
	}
	if _, err := s.repository.FindByUUID(ctx, organizationUUID); err != nil {
		return nil, err
	}
	return &domain.OrganizationAccess{OrganizationUUID: organizationUUID, Admin: true}, nil
}

func (s *organizationsService) ensureCanManage(ctx context.Context, actor domain.Actor, organizationUUID string) error {
	access, err := s.ResolveAccess(ctx, actor, organizationUUID)
	if err != nil {
		return err
	}
	if !access.CanManage() {
		return domain.NewForbiddenError("organizations.forbidden")
	}
	return nil
}

// lockedMember locks the organization row so concurrent member changes run one
// at a time and cannot both remove the last two owners.
func (s *organizationsService) lockedMember(ctx context.Context, organizationUUID string, userUUID string) (*domain.OrganizationMember, error) {
	organization, err := s.repository.LockByUUID(ctx, organizationUUID)
	if err != nil {
		return nil, err
	}
	if organization.Personal {
		return nil, domain.NewConflictError("organizations.personal.members")
	}
	return s.repository.FindMember(ctx, organizationUUID, userUUID)
}

func (s *organizationsService) ensureAnotherOwner(ctx context.Context, organizationUUID string) error {
	owners, err := s.repository.CountOwners(ctx, organizationUUID)
	if err != nil {
		return err
	}
	if owners <= 1 {
		return domain.NewConflictError("organizations.members.lastOwner")
	}
	return nil
}
