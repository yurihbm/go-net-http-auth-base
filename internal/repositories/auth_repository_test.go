package repositories_test

import (
	"context"
	"errors"
	"go-net-http-auth-base/internal/domain"
	"go-net-http-auth-base/internal/repositories"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupAuthRepoTest(t *testing.T) (domain.AuthRepository, domain.UsersRepository, *domain.User) {
	if testing.Short() {
		t.Skip("Skipping repository tests in short mode.")
	}

	ctx := context.Background()
	repo := repositories.NewAuthPostgresRepository(testDB)
	require.NotNil(t, repo)

	usersRepo := repositories.NewUsersPostgresRepository(testDB)
	require.NotNil(t, usersRepo)

	truncateTables(ctx, ownerDB)

	// Create a test user first
	user := domain.User{
		Name:         "Test User",
		Email:        "test@example.com",
		PasswordHash: "hashed_password",
	}

	createdUser, err := usersRepo.Create(context.Background(), user)
	require.NoError(t, err)
	require.NotNil(t, createdUser)

	return repo, usersRepo, createdUser
}

func TestAuthPostgresRepository_CreateUserOAuthProvider(t *testing.T) {
	repo, _, createdUser := setupAuthRepoTest(t)

	t.Run("success", func(t *testing.T) {
		provider := domain.UserOAuthProvider{
			UserUUID:       createdUser.UUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: "google_user_123",
			ProviderEmail:  "test@gmail.com",
		}

		createdProvider, err := repo.CreateUserOAuthProvider(context.Background(), provider)
		require.NoError(t, err)
		require.NotNil(t, createdProvider)
		assert.NotEmpty(t, createdProvider.UUID)
		assert.Equal(t, createdUser.UUID, createdProvider.UserUUID)
		assert.Equal(t, domain.OAuthProviderGoogle, createdProvider.Provider)
		assert.Equal(t, "google_user_123", createdProvider.ProviderUserID)
		assert.Equal(t, "test@gmail.com", createdProvider.ProviderEmail)
		assert.NotEqual(t, createdProvider.CreatedAt, 0)
	})

	t.Run("conflict", func(t *testing.T) {
		provider := domain.UserOAuthProvider{
			UserUUID:       createdUser.UUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: "google_user_conflict",
			ProviderEmail:  "conflict@gmail.com",
		}

		_, err := repo.CreateUserOAuthProvider(context.Background(), provider)
		require.NoError(t, err)

		_, err = repo.CreateUserOAuthProvider(context.Background(), provider)
		require.Error(t, err)
		var conflictErr *domain.ConflictError
		assert.True(t, errors.As(err, &conflictErr))
	})

	t.Run("invalid user uuid", func(t *testing.T) {
		provider := domain.UserOAuthProvider{
			UserUUID:       "invalid-uuid",
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: "google_user_456",
			ProviderEmail:  "test2@gmail.com",
		}

		_, err := repo.CreateUserOAuthProvider(context.Background(), provider)
		require.Error(t, err)
		var validationErr *domain.ValidationError
		assert.True(t, errors.As(err, &validationErr))
	})

	t.Run("user not found (fk violation)", func(t *testing.T) {
		// Use a valid UUID but one that doesn't exist in the DB
		nonExistentUserUUID := uuid.Must(uuid.NewV7()).String()
		provider := domain.UserOAuthProvider{
			UserUUID:       nonExistentUserUUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: "google_user_999",
			ProviderEmail:  "test999@gmail.com",
		}

		_, err := repo.CreateUserOAuthProvider(context.Background(), provider)
		require.Error(t, err)
		var notFoundErr *domain.NotFoundError
		assert.True(t, errors.As(err, &notFoundErr))
		assert.Equal(t, "auth.user.notFound", notFoundErr.Error())
	})
}

func TestAuthPostgresRepository_GetUserOAuthProviderByProviderAndProviderUserID(t *testing.T) {
	repo, _, createdUser := setupAuthRepoTest(t)

	// Setup data
	provider := domain.UserOAuthProvider{
		UserUUID:       createdUser.UUID,
		Provider:       domain.OAuthProviderGoogle,
		ProviderUserID: "google_user_123",
		ProviderEmail:  "test@gmail.com",
	}
	createdProvider, err := repo.CreateUserOAuthProvider(context.Background(), provider)
	require.NoError(t, err)

	t.Run("success", func(t *testing.T) {
		foundProvider, err := repo.GetUserOAuthProviderByProviderAndProviderUserID(context.Background(),
			domain.OAuthProviderGoogle,
			"google_user_123",
		)
		require.NoError(t, err)
		require.NotNil(t, foundProvider)
		assert.Equal(t, createdProvider.UUID, foundProvider.UUID)
		assert.Equal(t, createdUser.UUID, foundProvider.UserUUID)
		assert.Equal(t, domain.OAuthProviderGoogle, foundProvider.Provider)
		assert.Equal(t, "google_user_123", foundProvider.ProviderUserID)
		assert.Equal(t, "test@gmail.com", foundProvider.ProviderEmail)
	})

	t.Run("not found", func(t *testing.T) {
		foundProvider, err := repo.GetUserOAuthProviderByProviderAndProviderUserID(context.Background(),
			domain.OAuthProviderGoogle,
			"nonexistent_user_id",
		)
		require.Error(t, err)
		assert.Nil(t, foundProvider)
		var notFoundErr *domain.NotFoundError
		assert.True(t, errors.As(err, &notFoundErr))
	})
}

func TestAuthPostgresRepository_ListUserOAuthProvidersByUserUUID(t *testing.T) {
	repo, _, createdUser := setupAuthRepoTest(t)

	// Setup initial provider
	provider := domain.UserOAuthProvider{
		UserUUID:       createdUser.UUID,
		Provider:       domain.OAuthProviderGoogle,
		ProviderUserID: "google_user_123",
		ProviderEmail:  "test@gmail.com",
	}
	createdProvider, err := repo.CreateUserOAuthProvider(context.Background(), provider)
	require.NoError(t, err)

	t.Run("success with one provider", func(t *testing.T) {
		providers, err := repo.ListUserOAuthProvidersByUserUUID(context.Background(), createdUser.UUID)
		require.NoError(t, err)
		require.NotNil(t, providers)
		assert.Equal(t, 1, len(providers))
		assert.Equal(t, createdProvider.UUID, providers[0].UUID)
		assert.Equal(t, createdUser.UUID, providers[0].UserUUID)
	})

	t.Run("success with multiple providers", func(t *testing.T) {
		// Add another provider for the same user
		provider2 := domain.UserOAuthProvider{
			UserUUID:       createdUser.UUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: "google_user_789",
			ProviderEmail:  "test3@gmail.com",
		}

		_, err := repo.CreateUserOAuthProvider(context.Background(), provider2)
		require.NoError(t, err)

		providers, err := repo.ListUserOAuthProvidersByUserUUID(context.Background(), createdUser.UUID)
		require.NoError(t, err)
		require.NotNil(t, providers)
		assert.Equal(t, 2, len(providers))
	})

	t.Run("not found", func(t *testing.T) {
		nonExistentUserUUID := uuid.Must(uuid.NewV7()).String()
		providers, err := repo.ListUserOAuthProvidersByUserUUID(context.Background(), nonExistentUserUUID)
		require.NoError(t, err)
		assert.Empty(t, providers)
	})

	t.Run("invalid uuid", func(t *testing.T) {
		_, err := repo.ListUserOAuthProvidersByUserUUID(context.Background(), "invalid-uuid")
		require.Error(t, err)
		var validationErr *domain.ValidationError
		assert.True(t, errors.As(err, &validationErr))
	})
}

func TestAuthPostgresRepository_DeleteUserOAuthProvider(t *testing.T) {
	repo, _, createdUser := setupAuthRepoTest(t)

	t.Run("success", func(t *testing.T) {
		// Create a provider to delete
		provider := domain.UserOAuthProvider{
			UserUUID:       createdUser.UUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: "google_user_delete_test",
			ProviderEmail:  "delete@gmail.com",
		}

		providerToDelete, err := repo.CreateUserOAuthProvider(context.Background(), provider)
		require.NoError(t, err)

		err = repo.DeleteUserOAuthProvider(context.Background(), providerToDelete.UUID)
		require.NoError(t, err)

		// Verify it's deleted
		providers, err := repo.ListUserOAuthProvidersByUserUUID(context.Background(), createdUser.UUID)
		require.NoError(t, err)

		for _, p := range providers {
			assert.NotEqual(t, providerToDelete.UUID, p.UUID)
		}
	})

	t.Run("idempotent delete", func(t *testing.T) {
		// Deleting a non-existent UUID should not return an error
		err := repo.DeleteUserOAuthProvider(context.Background(), uuid.Must(uuid.NewV7()).String())
		assert.NoError(t, err)
	})

	t.Run("invalid uuid", func(t *testing.T) {
		err := repo.DeleteUserOAuthProvider(context.Background(), "invalid-uuid")
		require.Error(t, err)
		var validationErr *domain.ValidationError
		assert.True(t, errors.As(err, &validationErr))
	})
}

func TestAuthPostgresRepository_DeleteOAuthProvidersCreatedSince(t *testing.T) {
	repo, _, createdUser := setupAuthRepoTest(t)
	ctx := context.Background()

	createProvider := func(t *testing.T, providerUserID string) *domain.UserOAuthProvider {
		t.Helper()
		provider, err := repo.CreateUserOAuthProvider(ctx, domain.UserOAuthProvider{
			UserUUID:       createdUser.UUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: providerUserID,
			ProviderEmail:  "test@gmail.com",
		})
		require.NoError(t, err)
		return provider
	}

	t.Run("success deletes only providers created since the cutoff", func(t *testing.T) {
		old := createProvider(t, "old")
		recent := createProvider(t, "recent")
		_, err := testDB.Exec(ctx, "UPDATE user_oauth_providers SET created_at = now() - interval '2 days' WHERE uuid = $1", old.UUID)
		require.NoError(t, err)

		err = repo.DeleteOAuthProvidersCreatedSince(ctx, createdUser.UUID, time.Now().Add(-time.Hour))

		require.NoError(t, err)
		providers, err := repo.ListUserOAuthProvidersByUserUUID(ctx, createdUser.UUID)
		require.NoError(t, err)
		require.Len(t, providers, 1)
		assert.Equal(t, old.UUID, providers[0].UUID)
		assert.NotEqual(t, recent.UUID, providers[0].UUID)
	})

	t.Run("error - invalid uuid", func(t *testing.T) {
		err := repo.DeleteOAuthProvidersCreatedSince(ctx, "invalid", time.Now())

		var validationErr *domain.ValidationError
		assert.True(t, errors.As(err, &validationErr))
	})
}

func TestAuthPostgresRepository_DeleteUserOAuthProviderOfUser(t *testing.T) {
	repo, usersRepo, createdUser := setupAuthRepoTest(t)
	ctx := context.Background()

	createProvider := func(t *testing.T, userUUID string, providerUserID string) *domain.UserOAuthProvider {
		t.Helper()
		provider, err := repo.CreateUserOAuthProvider(ctx, domain.UserOAuthProvider{
			UserUUID:       userUUID,
			Provider:       domain.OAuthProviderGoogle,
			ProviderUserID: providerUserID,
			ProviderEmail:  "test@gmail.com",
		})
		require.NoError(t, err)
		return provider
	}

	t.Run("success deletes the user's own link", func(t *testing.T) {
		provider := createProvider(t, createdUser.UUID, "own")

		deleted, err := repo.DeleteUserOAuthProviderOfUser(ctx, createdUser.UUID, provider.UUID)

		require.NoError(t, err)
		assert.True(t, deleted)
		providers, err := repo.ListUserOAuthProvidersByUserUUID(ctx, createdUser.UUID)
		require.NoError(t, err)
		assert.Empty(t, providers)
	})

	t.Run("keeps another user's link", func(t *testing.T) {
		other, err := usersRepo.Create(ctx, domain.User{Name: "Other", Email: "other@example.com", PasswordHash: "hash"})
		require.NoError(t, err)
		provider := createProvider(t, other.UUID, "others")

		deleted, err := repo.DeleteUserOAuthProviderOfUser(ctx, createdUser.UUID, provider.UUID)

		require.NoError(t, err)
		assert.False(t, deleted)
		providers, err := repo.ListUserOAuthProvidersByUserUUID(ctx, other.UUID)
		require.NoError(t, err)
		assert.Len(t, providers, 1)
	})

	t.Run("reports nothing deleted when the link is already gone", func(t *testing.T) {
		provider := createProvider(t, createdUser.UUID, "twice")
		_, err := repo.DeleteUserOAuthProviderOfUser(ctx, createdUser.UUID, provider.UUID)
		require.NoError(t, err)

		deleted, err := repo.DeleteUserOAuthProviderOfUser(ctx, createdUser.UUID, provider.UUID)

		require.NoError(t, err)
		assert.False(t, deleted)
	})

	t.Run("error - invalid uuids", func(t *testing.T) {
		var validationErr *domain.ValidationError

		_, err := repo.DeleteUserOAuthProviderOfUser(ctx, "invalid", uuid.Must(uuid.NewV7()).String())
		assert.True(t, errors.As(err, &validationErr))

		_, err = repo.DeleteUserOAuthProviderOfUser(ctx, createdUser.UUID, "invalid")
		assert.True(t, errors.As(err, &validationErr))
	})
}
