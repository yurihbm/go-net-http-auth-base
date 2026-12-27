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

func (m *OrganizationsRepositoryMock) IsSoleOwnerWithMembers(ctx context.Context, userUUID string) (bool, error) {
	args := m.Called(userUUID)
	return args.Bool(0), args.Error(1)
}

func (m *OrganizationsRepositoryMock) DeleteSharedWithOnlyMember(ctx context.Context, userUUID string) error {
	args := m.Called(userUUID)
	return args.Error(0)
}
