package mocks

import (
	"context"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/mock"
)

type OrganizationInvitationsServiceMock struct {
	mock.Mock
}

var _ domain.OrganizationInvitationsService = (*OrganizationInvitationsServiceMock)(nil)

func (m *OrganizationInvitationsServiceMock) Create(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.CreateOrganizationInvitationDTO) (*domain.OrganizationInvitation, error) {
	args := m.Called(actor, organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationInvitation), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsServiceMock) List(ctx context.Context, actor domain.Actor, organizationUUID string, dto domain.ListOrganizationInvitationsDTO) (*domain.Page[domain.OrganizationInvitation], error) {
	args := m.Called(actor, organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.Page[domain.OrganizationInvitation]), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsServiceMock) Delete(ctx context.Context, actor domain.Actor, organizationUUID string, invitationUUID string) error {
	args := m.Called(actor, organizationUUID, invitationUUID)
	return args.Error(0)
}

func (m *OrganizationInvitationsServiceMock) ListMine(ctx context.Context) ([]domain.OrganizationInvitationDetails, error) {
	args := m.Called()
	if args.Get(0) != nil {
		return args.Get(0).([]domain.OrganizationInvitationDetails), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsServiceMock) Accept(ctx context.Context, invitationUUID string) (*domain.OrganizationMember, error) {
	args := m.Called(invitationUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationMember), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsServiceMock) Decline(ctx context.Context, invitationUUID string) error {
	args := m.Called(invitationUUID)
	return args.Error(0)
}
