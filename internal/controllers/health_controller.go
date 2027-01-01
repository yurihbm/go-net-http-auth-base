package controllers

import (
	"context"
	"go-net-http-auth-base/internal/api"
	"net/http"
	"time"
)

type Pinger interface {
	Ping(ctx context.Context) error
}

type HealthController struct {
	db     Pinger
	commit string
}

func NewHealthController(db Pinger, commit string) *HealthController {
	return &HealthController{
		db:     db,
		commit: commit,
	}
}

func (c *HealthController) RegisterRoutes(router *http.ServeMux) {
	router.HandleFunc("GET /health", c.Health)
	router.HandleFunc("GET /ready", c.Ready)
}

// @Summary	Liveness check
// @ID			getHealth
// @Tags		health
// @Produce	json
// @Success	200	{object}	api.ResponseBody[string]	"OK"
// @Router		/health [get]
func (c *HealthController) Health(w http.ResponseWriter, r *http.Request) {
	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[string]{
		Data: "OK",
	})
}

// @Summary		Readiness check
// @ID			getReadiness
// @Description	Pings the database. Every response carries the running commit in X-Commit; with ?commit= it also checks that this commit is the one running, which is how a deploy is confirmed.
// @Tags			health
// @Produce		json
// @Param			commit	query		string						false	"Commit expected to be running"
// @Success		200	{object}	api.ResponseBody[string]	"OK"
// @Header			200,412,503	{string}	X-Commit	"Running commit"
// @Failure		412	{object}	api.ResponseBody[any]		"Commit mismatch"
// @Failure		503	{object}	api.ResponseBody[any]		"Database not ready"
// @Router			/ready [get]
func (c *HealthController) Ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	w.Header().Set("X-Commit", c.commit)

	if err := c.db.Ping(ctx); err != nil {
		api.WriteJSONResponse(w, http.StatusServiceUnavailable, api.ResponseBody[any]{
			Error: "Database not ready",
		})
		return
	}

	if want := r.URL.Query().Get("commit"); want != "" && want != c.commit {
		api.WriteJSONResponse(w, http.StatusPreconditionFailed, api.ResponseBody[any]{
			Error: "Commit mismatch",
		})
		return
	}

	api.WriteJSONResponse(w, http.StatusOK, api.ResponseBody[string]{
		Data: "OK",
	})
}
