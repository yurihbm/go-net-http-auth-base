package services_test

import (
	"context"
	"errors"
	"testing"

	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/mocks"
	"go-net-http-auth-base/internal/services"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	testOrganizationUUID = "0190a1b2-0000-7000-8000-000000000001"
	testMemberUUID       = "0190a1b2-0000-7000-8000-000000000002"
)

var (
	organizationUser  = domain.Actor{UUID: "0190a1b2-0000-7000-8000-0000000000aa", Role: domain.RoleUser}
	organizationAdmin = domain.Actor{UUID: "0190a1b2-0000-7000-8000-0000000000bb", Role: domain.RoleAdmin}
)

func newTestOrganizationsService() (domain.OrganizationsService, *mocks.OrganizationsRepositoryMock, *mocks.TransactorMock) {
	repo := new(mocks.OrganizationsRepositoryMock)
	transactor := newTransactorMock()
	return services.NewOrganizationsService(repo, transactor), repo, transactor
}

func expectMembership(repo *mocks.OrganizationsRepositoryMock, actor domain.Actor, role domain.OrganizationRole) {
	repo.On("FindMember", testOrganizationUUID, actor.UUID).Return(&domain.OrganizationMember{
		OrganizationUUID: testOrganizationUUID,
		UserUUID:         actor.UUID,
		Role:             role,
	}, nil).Once()
}

func expectNoMembership(repo *mocks.OrganizationsRepositoryMock, actor domain.Actor) {
	repo.On("FindMember", testOrganizationUUID, actor.UUID).Return(nil, domain.NewNotFoundError("organizations.members.notFound")).Once()
}

func expectLockedOrganization(repo *mocks.OrganizationsRepositoryMock, personal bool) {
	repo.On("LockByUUID", testOrganizationUUID).Return(&domain.Organization{UUID: testOrganizationUUID, Personal: personal}, nil).Once()
}

func expectTargetMember(repo *mocks.OrganizationsRepositoryMock, role domain.OrganizationRole) {
	repo.On("FindMember", testOrganizationUUID, testMemberUUID).Return(&domain.OrganizationMember{
		OrganizationUUID: testOrganizationUUID,
		UserUUID:         testMemberUUID,
		Role:             role,
	}, nil).Once()
}

func assertErrorKey[T error](t *testing.T, err error, key string) {
	t.Helper()
	var target T
	require.ErrorAs(t, err, &target)
	assert.Equal(t, key, err.Error())
}

func TestNewOrganizationsService(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, _, _ := newTestOrganizationsService()
		assert.NotNil(t, service)
	})
}

func TestOrganizationsService_Create(t *testing.T) {
	t.Run("success - the actor becomes the owner", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		created := &domain.Organization{UUID: testOrganizationUUID, Name: "Acme"}
		repo.On("CreateWithOwner", domain.Organization{Name: "Acme"}, organizationUser.UUID).Return(created, nil).Once()

		organization, err := service.Create(context.Background(), organizationUser, domain.CreateOrganizationDTO{Name: "Acme"})

		require.NoError(t, err)
		assert.Equal(t, created, organization)
	})

	t.Run("error - repository", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("CreateWithOwner", mock.Anything, mock.Anything).Return(nil, errors.New("boom")).Once()

		organization, err := service.Create(context.Background(), organizationUser, domain.CreateOrganizationDTO{Name: "Acme"})

		require.Error(t, err)
		assert.Nil(t, organization)
	})
}

func TestOrganizationsService_Get(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		found := &domain.Organization{UUID: testOrganizationUUID}
		repo.On("FindByUUID", testOrganizationUUID).Return(found, nil).Once()

		organization, err := service.Get(context.Background(), organizationUser, testOrganizationUUID)

		require.NoError(t, err)
		assert.Equal(t, found, organization)
	})

	t.Run("error - not visible", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("FindByUUID", testOrganizationUUID).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()

		organization, err := service.Get(context.Background(), organizationUser, testOrganizationUUID)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, organization)
	})
}

func TestOrganizationsService_ResolveAccess(t *testing.T) {
	t.Run("success - no organization selects the personal one", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("FindPersonalByOwner", organizationUser.UUID).Return(&domain.Organization{UUID: testOrganizationUUID, Personal: true}, nil).Once()

		access, err := service.ResolveAccess(context.Background(), organizationUser, "")

		require.NoError(t, err)
		assert.Equal(t, &domain.OrganizationAccess{OrganizationUUID: testOrganizationUUID, Role: domain.OrganizationRoleOwner}, access)
	})

	t.Run("success - member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleViewer)

		access, err := service.ResolveAccess(context.Background(), organizationUser, testOrganizationUUID)

		require.NoError(t, err)
		assert.Equal(t, &domain.OrganizationAccess{OrganizationUUID: testOrganizationUUID, Role: domain.OrganizationRoleViewer}, access)
	})

	t.Run("success - admin member keeps the role", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationAdmin, domain.OrganizationRoleEditor)

		access, err := service.ResolveAccess(context.Background(), organizationAdmin, testOrganizationUUID)

		require.NoError(t, err)
		assert.Equal(t, &domain.OrganizationAccess{OrganizationUUID: testOrganizationUUID, Role: domain.OrganizationRoleEditor, Admin: true}, access)
	})

	t.Run("success - admin outside the organization", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationAdmin)
		repo.On("FindByUUID", testOrganizationUUID).Return(&domain.Organization{UUID: testOrganizationUUID}, nil).Once()

		access, err := service.ResolveAccess(context.Background(), organizationAdmin, testOrganizationUUID)

		require.NoError(t, err)
		assert.Equal(t, &domain.OrganizationAccess{OrganizationUUID: testOrganizationUUID, Admin: true}, access)
	})

	t.Run("error - admin and the organization does not exist", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationAdmin)
		repo.On("FindByUUID", testOrganizationUUID).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()

		access, err := service.ResolveAccess(context.Background(), organizationAdmin, testOrganizationUUID)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, access)
	})

	t.Run("error - not a member hides the organization", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationUser)

		access, err := service.ResolveAccess(context.Background(), organizationUser, testOrganizationUUID)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, access)
		repo.AssertNotCalled(t, "FindByUUID", mock.Anything)
	})

	t.Run("error - membership lookup fails", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("FindMember", testOrganizationUUID, organizationUser.UUID).Return(nil, errors.New("boom")).Once()

		access, err := service.ResolveAccess(context.Background(), organizationUser, testOrganizationUUID)

		require.EqualError(t, err, "boom")
		assert.Nil(t, access)
	})

	t.Run("error - personal organization lookup fails", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("FindPersonalByOwner", organizationUser.UUID).Return(nil, domain.NewNotFoundError("organizations.notFound")).Once()

		access, err := service.ResolveAccess(context.Background(), organizationUser, "")

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, access)
	})
}

func TestOrganizationsService_Update(t *testing.T) {
	name := "Renamed"
	dto := domain.UpdateOrganizationDTO{Name: &name}

	t.Run("success - owner", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		updated := &domain.Organization{UUID: testOrganizationUUID, Name: name}
		repo.On("Update", testOrganizationUUID, dto).Return(updated, nil).Once()

		organization, err := service.Update(context.Background(), organizationUser, testOrganizationUUID, dto)

		require.NoError(t, err)
		assert.Equal(t, updated, organization)
	})

	t.Run("error - editor cannot manage", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleEditor)

		organization, err := service.Update(context.Background(), organizationUser, testOrganizationUUID, dto)

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		assert.Nil(t, organization)
		repo.AssertNotCalled(t, "Update", mock.Anything, mock.Anything)
	})

	t.Run("error - not a member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationUser)

		organization, err := service.Update(context.Background(), organizationUser, testOrganizationUUID, dto)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, organization)
	})
}

func TestOrganizationsService_Delete(t *testing.T) {
	t.Run("success - owner", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		repo.On("FindByUUID", testOrganizationUUID).Return(&domain.Organization{UUID: testOrganizationUUID}, nil).Once()
		repo.On("Delete", testOrganizationUUID).Return(nil).Once()

		err := service.Delete(context.Background(), organizationUser, testOrganizationUUID)

		require.NoError(t, err)
		repo.AssertExpectations(t)
	})

	t.Run("error - personal organization", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		repo.On("FindByUUID", testOrganizationUUID).Return(&domain.Organization{UUID: testOrganizationUUID, Personal: true}, nil).Once()

		err := service.Delete(context.Background(), organizationUser, testOrganizationUUID)

		assertErrorKey[*domain.ConflictError](t, err, "organizations.personal.delete")
		repo.AssertNotCalled(t, "Delete", mock.Anything)
	})

	t.Run("error - viewer cannot manage", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleViewer)

		err := service.Delete(context.Background(), organizationUser, testOrganizationUUID)

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		repo.AssertNotCalled(t, "Delete", mock.Anything)
	})

	t.Run("error - lookup fails", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		repo.On("FindByUUID", testOrganizationUUID).Return(nil, errors.New("boom")).Once()

		err := service.Delete(context.Background(), organizationUser, testOrganizationUUID)

		require.EqualError(t, err, "boom")
	})
}

func TestOrganizationsService_List(t *testing.T) {
	t.Run("success - fetches one extra item for the next cursor", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		items := []domain.Organization{{UUID: "c"}, {UUID: "b"}, {UUID: "a"}}
		repo.On("List", domain.ListOrganizationsDTO{Limit: 3}).Return(items, int64(5), nil).Once()

		page, err := service.List(context.Background(), domain.ListOrganizationsDTO{Limit: 2})

		require.NoError(t, err)
		assert.Equal(t, items[:2], page.Items)
		assert.Equal(t, int64(5), page.Total)
		require.NotNil(t, page.NextCursor)
		assert.Equal(t, "b", *page.NextCursor)
	})

	t.Run("error - repository", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("List", mock.Anything).Return(nil, int64(0), errors.New("boom")).Once()

		page, err := service.List(context.Background(), domain.ListOrganizationsDTO{Limit: 2})

		require.Error(t, err)
		assert.Nil(t, page)
	})
}

func TestOrganizationsService_ListForUser(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		items := []domain.OrganizationMembership{{UUID: "b"}, {UUID: "a"}}
		repo.On("ListForUser", organizationUser.UUID, domain.ListOrganizationsDTO{Limit: 2}).Return(items, int64(2), nil).Once()

		page, err := service.ListForUser(context.Background(), organizationUser, domain.ListOrganizationsDTO{Limit: 1})

		require.NoError(t, err)
		assert.Equal(t, items[:1], page.Items)
		require.NotNil(t, page.NextCursor)
		assert.Equal(t, "b", *page.NextCursor)
	})

	t.Run("error - repository", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		repo.On("ListForUser", mock.Anything, mock.Anything).Return(nil, int64(0), errors.New("boom")).Once()

		page, err := service.ListForUser(context.Background(), organizationUser, domain.ListOrganizationsDTO{Limit: 1})

		require.Error(t, err)
		assert.Nil(t, page)
	})
}

func TestOrganizationsService_ListMembers(t *testing.T) {
	t.Run("success - any member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleViewer)
		items := []domain.OrganizationMemberDetails{
			{UserUUID: "b"},
			{UserUUID: "a"},
		}
		repo.On("ListMembers", testOrganizationUUID, domain.ListOrganizationMembersDTO{Limit: 2}).Return(items, int64(2), nil).Once()

		page, err := service.ListMembers(context.Background(), organizationUser, testOrganizationUUID, domain.ListOrganizationMembersDTO{Limit: 1})

		require.NoError(t, err)
		assert.Equal(t, items[:1], page.Items)
		require.NotNil(t, page.NextCursor)
		assert.Equal(t, "b", *page.NextCursor)
	})

	t.Run("error - not a member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationUser)

		page, err := service.ListMembers(context.Background(), organizationUser, testOrganizationUUID, domain.ListOrganizationMembersDTO{Limit: 1})

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
		assert.Nil(t, page)
		repo.AssertNotCalled(t, "ListMembers", mock.Anything, mock.Anything)
	})

	t.Run("error - repository", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleViewer)
		repo.On("ListMembers", mock.Anything, mock.Anything).Return(nil, int64(0), errors.New("boom")).Once()

		page, err := service.ListMembers(context.Background(), organizationUser, testOrganizationUUID, domain.ListOrganizationMembersDTO{Limit: 1})

		require.Error(t, err)
		assert.Nil(t, page)
	})
}

func TestOrganizationsService_UpdateMemberRole(t *testing.T) {
	toEditor := domain.UpdateOrganizationMemberDTO{Role: domain.OrganizationRoleEditor}

	t.Run("success - owner promotes a viewer", func(t *testing.T) {
		service, repo, transactor := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		expectTargetMember(repo, domain.OrganizationRoleViewer)
		updated := &domain.OrganizationMember{UserUUID: testMemberUUID, Role: domain.OrganizationRoleEditor}
		repo.On("UpdateMemberRole", testOrganizationUUID, testMemberUUID, domain.OrganizationRoleEditor).Return(updated, nil).Once()

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		require.NoError(t, err)
		assert.Equal(t, updated, member)
		transactor.AssertCalled(t, "WithinTx")
		repo.AssertNotCalled(t, "CountOwners", mock.Anything)
	})

	t.Run("success - demoting an owner while another owner remains", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		expectTargetMember(repo, domain.OrganizationRoleOwner)
		repo.On("CountOwners", testOrganizationUUID).Return(int64(2), nil).Once()
		repo.On("UpdateMemberRole", testOrganizationUUID, testMemberUUID, domain.OrganizationRoleEditor).Return(&domain.OrganizationMember{}, nil).Once()

		_, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		require.NoError(t, err)
	})

	t.Run("success - admin outside the organization", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationAdmin)
		repo.On("FindByUUID", testOrganizationUUID).Return(&domain.Organization{UUID: testOrganizationUUID}, nil).Once()
		expectLockedOrganization(repo, false)
		expectTargetMember(repo, domain.OrganizationRoleViewer)
		repo.On("UpdateMemberRole", testOrganizationUUID, testMemberUUID, domain.OrganizationRoleEditor).Return(&domain.OrganizationMember{}, nil).Once()

		_, err := service.UpdateMemberRole(context.Background(), organizationAdmin, testOrganizationUUID, testMemberUUID, toEditor)

		require.NoError(t, err)
	})

	t.Run("error - demoting the last owner", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		expectTargetMember(repo, domain.OrganizationRoleOwner)
		repo.On("CountOwners", testOrganizationUUID).Return(int64(1), nil).Once()

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		assertErrorKey[*domain.ConflictError](t, err, "organizations.members.lastOwner")
		assert.Nil(t, member)
		repo.AssertNotCalled(t, "UpdateMemberRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("error - personal organization", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, true)

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		assertErrorKey[*domain.ConflictError](t, err, "organizations.personal.members")
		assert.Nil(t, member)
	})

	t.Run("error - editor cannot manage", func(t *testing.T) {
		service, repo, transactor := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleEditor)

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		assert.Nil(t, member)
		transactor.AssertNotCalled(t, "WithinTx")
	})

	t.Run("error - target is not a member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		repo.On("FindMember", testOrganizationUUID, testMemberUUID).Return(nil, domain.NewNotFoundError("organizations.members.notFound")).Once()

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.members.notFound")
		assert.Nil(t, member)
	})

	t.Run("error - lock fails", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		repo.On("LockByUUID", testOrganizationUUID).Return(nil, errors.New("boom")).Once()

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		require.EqualError(t, err, "boom")
		assert.Nil(t, member)
	})

	t.Run("error - counting owners fails", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		expectTargetMember(repo, domain.OrganizationRoleOwner)
		repo.On("CountOwners", testOrganizationUUID).Return(int64(0), errors.New("boom")).Once()

		member, err := service.UpdateMemberRole(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID, toEditor)

		require.EqualError(t, err, "boom")
		assert.Nil(t, member)
	})
}

func TestOrganizationsService_RemoveMember(t *testing.T) {
	t.Run("success - owner removes a viewer", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		expectTargetMember(repo, domain.OrganizationRoleViewer)
		repo.On("RemoveMember", testOrganizationUUID, testMemberUUID).Return(nil).Once()

		err := service.RemoveMember(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID)

		require.NoError(t, err)
		repo.AssertExpectations(t)
	})

	t.Run("success - a viewer leaves", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		self := domain.Actor{UUID: testMemberUUID, Role: domain.RoleUser}
		repo.On("FindMember", testOrganizationUUID, testMemberUUID).Return(&domain.OrganizationMember{UserUUID: testMemberUUID, Role: domain.OrganizationRoleViewer}, nil).Twice()
		expectLockedOrganization(repo, false)
		repo.On("RemoveMember", testOrganizationUUID, testMemberUUID).Return(nil).Once()

		err := service.RemoveMember(context.Background(), self, testOrganizationUUID, testMemberUUID)

		require.NoError(t, err)
	})

	t.Run("error - the last owner leaves", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		self := domain.Actor{UUID: testMemberUUID, Role: domain.RoleUser}
		repo.On("FindMember", testOrganizationUUID, testMemberUUID).Return(&domain.OrganizationMember{UserUUID: testMemberUUID, Role: domain.OrganizationRoleOwner}, nil).Twice()
		expectLockedOrganization(repo, false)
		repo.On("CountOwners", testOrganizationUUID).Return(int64(1), nil).Once()

		err := service.RemoveMember(context.Background(), self, testOrganizationUUID, testMemberUUID)

		assertErrorKey[*domain.ConflictError](t, err, "organizations.members.lastOwner")
		repo.AssertNotCalled(t, "RemoveMember", mock.Anything, mock.Anything)
	})

	t.Run("error - personal organization", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, true)

		err := service.RemoveMember(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID)

		assertErrorKey[*domain.ConflictError](t, err, "organizations.personal.members")
	})

	t.Run("error - editor removes someone else", func(t *testing.T) {
		service, repo, transactor := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleEditor)

		err := service.RemoveMember(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID)

		assertErrorKey[*domain.ForbiddenError](t, err, "organizations.forbidden")
		transactor.AssertNotCalled(t, "WithinTx")
	})

	t.Run("error - not a member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectNoMembership(repo, organizationUser)

		err := service.RemoveMember(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.notFound")
	})

	t.Run("error - target is not a member", func(t *testing.T) {
		service, repo, _ := newTestOrganizationsService()
		expectMembership(repo, organizationUser, domain.OrganizationRoleOwner)
		expectLockedOrganization(repo, false)
		repo.On("FindMember", testOrganizationUUID, testMemberUUID).Return(nil, domain.NewNotFoundError("organizations.members.notFound")).Once()

		err := service.RemoveMember(context.Background(), organizationUser, testOrganizationUUID, testMemberUUID)

		assertErrorKey[*domain.NotFoundError](t, err, "organizations.members.notFound")
	})
}
