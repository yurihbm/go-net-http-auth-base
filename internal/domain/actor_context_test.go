package domain_test

import (
	"context"
	"testing"

	"go-net-http-auth-base/internal/domain"

	"github.com/stretchr/testify/assert"
)

func TestContextWithActor(t *testing.T) {
	t.Run("success - the actor is read back", func(t *testing.T) {
		actor := domain.Actor{UUID: "user-uuid", Role: domain.RoleAdmin}

		got, ok := domain.ActorFromContext(domain.ContextWithActor(context.Background(), actor))

		assert.True(t, ok)
		assert.Equal(t, actor, got)
	})

	t.Run("success - a later actor replaces the earlier one", func(t *testing.T) {
		ctx := domain.ContextWithActor(context.Background(), domain.Actor{UUID: "first"})

		got, _ := domain.ActorFromContext(domain.ContextWithActor(ctx, domain.Actor{UUID: "second"}))

		assert.Equal(t, "second", got.UUID)
	})
}

func TestActorFromContext(t *testing.T) {
	t.Run("error - no actor", func(t *testing.T) {
		got, ok := domain.ActorFromContext(context.Background())

		assert.False(t, ok)
		assert.Equal(t, domain.Actor{}, got)
	})
}
