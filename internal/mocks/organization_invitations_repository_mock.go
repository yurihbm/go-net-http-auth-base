package mocks

import (
	"context"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/mock"
)

type OrganizationInvitationsRepositoryMock struct {
	mock.Mock
}

var _ domain.OrganizationInvitationsRepository = (*OrganizationInvitationsRepositoryMock)(nil)

func (m *OrganizationInvitationsRepositoryMock) Upsert(ctx context.Context, invitation domain.OrganizationInvitation) (*domain.OrganizationInvitation, error) {
	args := m.Called(invitation)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationInvitation), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsRepositoryMock) List(ctx context.Context, organizationUUID string, dto domain.ListOrganizationInvitationsDTO) ([]domain.OrganizationInvitation, int64, error) {
	args := m.Called(organizationUUID, dto)
	if args.Get(0) != nil {
		return args.Get(0).([]domain.OrganizationInvitation), args.Get(1).(int64), args.Error(2)
	}
	return nil, 0, args.Error(2)
}

func (m *OrganizationInvitationsRepositoryMock) Delete(ctx context.Context, organizationUUID string, invitationUUID string) error {
	args := m.Called(organizationUUID, invitationUUID)
	return args.Error(0)
}

func (m *OrganizationInvitationsRepositoryMock) ListForCurrentUser(ctx context.Context) ([]domain.OrganizationInvitationDetails, error) {
	args := m.Called()
	if args.Get(0) != nil {
		return args.Get(0).([]domain.OrganizationInvitationDetails), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsRepositoryMock) Accept(ctx context.Context, invitationUUID string) (*domain.OrganizationMember, error) {
	args := m.Called(invitationUUID)
	if args.Get(0) != nil {
		return args.Get(0).(*domain.OrganizationMember), args.Error(1)
	}
	return nil, args.Error(1)
}

func (m *OrganizationInvitationsRepositoryMock) Decline(ctx context.Context, invitationUUID string) error {
	args := m.Called(invitationUUID)
	return args.Error(0)
}
