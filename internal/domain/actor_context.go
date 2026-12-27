package domain

import "context"

type actorContextKey struct{}

// The actor in the context is the user the database sees through row-level
// security (ADR-019); AuthMiddleware sets it for every authenticated request.
func ContextWithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorContextKey{}, actor)
}

func ActorFromContext(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorContextKey{}).(Actor)
	return actor, ok
}
