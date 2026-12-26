package mocks

import (
	"context"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/mock"
)

type OrganizationsRepositoryMock struct {
	mock.Mock
}

var _ domain.OrganizationsRepository = (*OrganizationsRepositoryMock)(nil)

func (m *OrganizationsRepositoryMock) CreateWithOwner(ctx context.Context, organization domain.Organization, ownerUUID string) (*domain.Organization, error) {
	args := m.Called(organization, ownerUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) FindPersonalByOwner(ctx context.Context, userUUID string) (*domain.Organization, error) {
	args := m.Called(userUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) AddMember(ctx context.Context, member domain.OrganizationMember) (*domain.OrganizationMember, error) {
	args := m.Called(member)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationMember), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) FindMember(ctx context.Context, organizationUUID string, userUUID string) (*domain.OrganizationMember, error) {
	args := m.Called(organizationUUID, userUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationMember), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) LockSharedByMember(ctx context.Context, userUUID string) error {
	args := m.Called(userUUID)
	return args.Error(0)
}

func (m *OrganizationsRepositoryMock) IsSoleOwnerWithMembers(ctx context.Context, userUUID string) (bool, error) {
	args := m.Called(userUUID)
	return args.Bool(0), args.Error(1)
}

func (m *OrganizationsRepositoryMock) DeleteSharedWithOnlyMember(ctx context.Context, userUUID string) error {
	args := m.Called(userUUID)
	return args.Error(0)
}

func (m *OrganizationsRepositoryMock) FindByUUID(ctx context.Context, organizationUUID string) (*domain.Organization, error) {
	args := m.Called(organizationUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) LockByUUID(ctx context.Context, organizationUUID string) (*domain.Organization, error) {
	args := m.Called(organizationUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) Update(ctx context.Context, organizationUUID string, dto domain.UpdateOrganizationDTO) (*domain.Organization, error) {
	args := m.Called(organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) Delete(ctx context.Context, organizationUUID string) error {
	args := m.Called(organizationUUID)
	return args.Error(0)
}

func (m *OrganizationsRepositoryMock) List(ctx context.Context, dto domain.ListOrganizationsDTO) ([]domain.Organization, int64, error) {
	args := m.Called(dto)
	if args.Get(0) != nil {
		return args.Get(0).([]domain.Organization), args.Get(1).(int64), args.Error(2)
	}
	return nil, 0, args.Error(2)
}

func (m *OrganizationsRepositoryMock) ListForUser(ctx context.Context, userUUID string, dto domain.ListOrganizationsDTO) ([]domain.OrganizationMembership, int64, error) {
	args := m.Called(userUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).([]domain.OrganizationMembership), args.Get(1).(int64), args.Error(2)
	}
	return nil, 0, args.Error(2)
}

func (m *OrganizationsRepositoryMock) ListMembers(ctx context.Context, organizationUUID string, dto domain.ListOrganizationMembersDTO) ([]domain.OrganizationMemberDetails, int64, error) {
	args := m.Called(organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).([]domain.OrganizationMemberDetails), args.Get(1).(int64), args.Error(2)
	}
	return nil, 0, args.Error(2)
}

func (m *OrganizationsRepositoryMock) UpdateMemberRole(ctx context.Context, organizationUUID string, userUUID string, role domain.OrganizationRole) (*domain.OrganizationMember, error) {
	args := m.Called(organizationUUID, userUUID, role)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationMember), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsRepositoryMock) RemoveMember(ctx context.Context, organizationUUID string, userUUID string) error {
	args := m.Called(organizationUUID, userUUID)
	return args.Error(0)
}

func (m *OrganizationsRepositoryMock) CountOwners(ctx context.Context, organizationUUID string) (int64, error) {
	args := m.Called(organizationUUID)
	return args.Get(0).(int64), args.Error(1)
}
