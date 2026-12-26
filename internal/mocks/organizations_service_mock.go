package mocks

import (
	"context"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/mock"
)

type OrganizationsServiceMock struct {
	mock.Mock
}

var _ domain.OrganizationsService = (*OrganizationsServiceMock)(nil)

func (m *OrganizationsServiceMock) Create(ctx context.Context, actor domain.Actor, dto domain.CreateOrganizationDTO) (*domain.Organization, error) {
	args := m.Called(actor, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) Get(ctx context.Context, actor domain.Actor, organizationUUID string) (*domain.Organization, error) {
	args := m.Called(actor, organizationUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) Update(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.UpdateOrganizationDTO) (*domain.Organization, error) {
	args := m.Called(actor, organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Organization), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) Delete(ctx context.Context, actor domain.Actor, organizationUUID string) error {
	args := m.Called(actor, organizationUUID)
	return args.Error(0)
}

func (m *OrganizationsServiceMock) List(ctx context.Context, dto domain.ListOrganizationsDTO) (*domain.Page[domain.Organization], error) {
	args := m.Called(dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Page[domain.Organization]), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) ListForUser(ctx context.Context, actor domain.Actor, dto domain.ListOrganizationsDTO) (*domain.Page[domain.OrganizationMembership], error) {
	args := m.Called(actor, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Page[domain.OrganizationMembership]), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) ListMembers(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.ListOrganizationMembersDTO) (*domain.Page[domain.OrganizationMemberDetails], error) {
	args := m.Called(actor, organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Page[domain.OrganizationMemberDetails]), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) UpdateMemberRole(ctx context.Context, actor domain.Actor, organizationUUID string, userUUID string, dto domain.UpdateOrganizationMemberDTO) (*domain.OrganizationMember, error) {
	args := m.Called(actor, organizationUUID, userUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationMember), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationsServiceMock) RemoveMember(ctx context.Context, actor domain.Actor, organizationUUID string, userUUID string) error {
	args := m.Called(actor, organizationUUID, userUUID)
	return args.Error(0)
}

func (m *OrganizationsServiceMock) ResolveAccess(ctx context.Context, actor domain.Actor, organizationUUID string) (*domain.OrganizationAccess, error) {
	args := m.Called(actor, organizationUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationAccess), args.Error(1)
	}
	return nil, args.Error(1)
}
