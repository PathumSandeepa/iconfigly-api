package access

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/google/uuid"
)

type actorContextKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorContextKey{}, actor)
}

func ActorFromContext(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorContextKey{}).(Actor)
	return actor, ok
}

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/projects/{projectID}/access/bindings", h.ListBindings)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/access/bindings", h.GrantBinding)
	mux.HandleFunc("DELETE /api/v1/projects/{projectID}/access/bindings/{bindingID}", h.RevokeBinding)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/access/inspect", h.InspectAccess)

	mux.HandleFunc("GET /api/v1/projects/{projectID}/access-requests", h.HandleListAccessRequests)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/access-requests", h.HandleRequestAccess)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/access-requests/{reqID}/review", h.HandleReviewAccess)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/access-requests/{reqID}/revoke", h.HandleRevokeAccess)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/access-requests/{reqID}/credentials", h.HandleIssueDynamicCredentials)
}

func (h *Handler) ListBindings(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	filter := ListBindingsFilter{
		ScopeType: ScopeType(r.URL.Query().Get("scope_type")),
	}
	if scopeIDStr := r.URL.Query().Get("scope_id"); scopeIDStr != "" {
		scopeID, err := uuid.Parse(scopeIDStr)
		if err != nil {
			httputil.WriteProblem(w, r, apperror.Validation("invalid scope id", map[string]string{
				"scope_id": "must be a valid UUID",
			}))
			return
		}
		filter.ScopeID = scopeID
	}

	targetScope := NewProjectScope(actor.OrganizationID, projectID)
	bindings, err := h.svc.ListBindings(r.Context(), actor, targetScope, projectID, filter)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*RoleBinding]{Data: bindings})
}

func (h *Handler) GrantBinding(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	var cmd GrantRoleCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	targetScope := Scope{
		Type:           cmd.ScopeType,
		ID:             cmd.ScopeID,
		OrganizationID: actor.OrganizationID,
		ProjectID:      &projectID,
	}

	binding, err := h.svc.GrantRole(r.Context(), actor, targetScope, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusCreated, httputil.Envelope[*RoleBinding]{Data: binding})
}

func (h *Handler) RevokeBinding(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	bindingID, err := uuid.Parse(r.PathValue("bindingID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid binding id", map[string]string{
			"bindingID": "must be a valid UUID",
		}))
		return
	}

	targetScope := NewProjectScope(actor.OrganizationID, projectID)
	if err := h.svc.RevokeRole(r.Context(), actor, targetScope, bindingID); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (h *Handler) InspectAccess(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	scopeTypeStr := r.URL.Query().Get("scope_type")
	scopeIDStr := r.URL.Query().Get("scope_id")

	if scopeTypeStr == "" || scopeIDStr == "" {
		httputil.WriteProblem(w, r, apperror.Validation("missing parameters", map[string]string{
			"scope_type": "is required",
			"scope_id":   "is required",
		}))
		return
	}

	scopeID, err := uuid.Parse(scopeIDStr)
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid scope id", map[string]string{
			"scope_id": "must be a valid UUID",
		}))
		return
	}

	var envIDPtr *uuid.UUID
	if envIDStr := r.URL.Query().Get("environment_id"); envIDStr != "" {
		if envID, err := uuid.Parse(envIDStr); err == nil {
			envIDPtr = &envID
		}
	}

	targetScope := Scope{
		Type:           ScopeType(scopeTypeStr),
		ID:             scopeID,
		OrganizationID: actor.OrganizationID,
		ProjectID:      &projectID,
		EnvironmentID:  envIDPtr,
	}

	inspection, err := h.svc.InspectTargetAccess(r.Context(), actor, targetScope)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*TargetAccessInspection]{Data: inspection})
}

func (h *Handler) resolveActor(r *http.Request) (Actor, error) {
	if actor, ok := ActorFromContext(r.Context()); ok {
		return actor, nil
	}

	orgIDStr := r.Header.Get("X-Organization-ID")
	if orgIDStr == "" {
		orgIDStr = r.URL.Query().Get("organization_id")
	}

	if orgIDStr == "" {
		return Actor{}, apperror.Unauthorized("authentication required")
	}

	orgID, err := uuid.Parse(orgIDStr)
	if err != nil {
		return Actor{}, apperror.Validation("invalid organization id", map[string]string{
			"organization_id": "must be a valid UUID",
		})
	}

	userID := uuid.Nil
	if userIDStr := r.Header.Get("X-User-ID"); userIDStr != "" {
		if parsed, err := uuid.Parse(userIDStr); err == nil {
			userID = parsed
		}
	}
	if userID == uuid.Nil {
		userID = uuid.Must(uuid.NewV7())
	}

	isSuperAdmin := r.Header.Get("X-Is-Super-Admin") == "true"

	return Actor{
		UserID:         userID,
		OrganizationID: orgID,
		IsSuperAdmin:   isSuperAdmin,
		TeamIDs:        []uuid.UUID{},
		LeadTeamIDs:    []uuid.UUID{},
	}, nil
}

func (h *Handler) HandleListAccessRequests(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	var filter ListAccessRequestsFilter
	if rawEnv := r.URL.Query().Get("env_id"); rawEnv != "" {
		envID, err := uuid.Parse(rawEnv)
		if err != nil {
			httputil.WriteProblem(w, r, apperror.Validation("invalid env_id query parameter", map[string]string{
				"env_id": "must be a valid UUID",
			}))
			return
		}
		filter.EnvironmentID = &envID
	}
	if rawStatus := r.URL.Query().Get("status"); rawStatus != "" {
		st := AccessRequestStatus(rawStatus)
		if !IsValidAccessRequestStatus(st) {
			httputil.WriteProblem(w, r, apperror.Validation("invalid status query parameter", map[string]string{
				"status": "must be PENDING, ACTIVE, REJECTED, EXPIRED, or REVOKED",
			}))
			return
		}
		filter.Status = &st
	}

	requests, err := h.svc.ListAccessRequests(r.Context(), actor, projectID, filter)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*AccessRequest]{Data: requests})
}

func (h *Handler) HandleRequestAccess(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	var cmd RequestAccessCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	req, err := h.svc.RequestTemporaryAccess(r.Context(), actor, projectID, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusCreated, httputil.Envelope[*AccessRequest]{Data: req})
}

func (h *Handler) HandleReviewAccess(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, reqID, err := parseProjectAndAccessRequestID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	var cmd ReviewAccessCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	req, err := h.svc.ReviewTemporaryAccess(r.Context(), actor, projectID, reqID, cmd.Decision, cmd.Comment)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*AccessRequest]{Data: req})
}

func (h *Handler) HandleRevokeAccess(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, reqID, err := parseProjectAndAccessRequestID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	var cmd RevokeAccessCmd
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
				"body": "could not decode request body",
			}))
			return
		}
	}

	req, err := h.svc.RevokeTemporaryAccess(r.Context(), actor, projectID, reqID, cmd.Reason)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*AccessRequest]{Data: req})
}

func (h *Handler) HandleIssueDynamicCredentials(w http.ResponseWriter, r *http.Request) {
	actor, err := h.resolveActor(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	projectID, reqID, err := parseProjectAndAccessRequestID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	creds, err := h.svc.IssueDynamicCredentialsForAccess(r.Context(), actor, projectID, reqID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*EphemeralCredentialsDTO]{Data: creds})
}

func parseProjectAndAccessRequestID(r *http.Request) (uuid.UUID, uuid.UUID, error) {
	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		return uuid.Nil, uuid.Nil, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		})
	}
	reqID, err := uuid.Parse(r.PathValue("reqID"))
	if err != nil {
		return uuid.Nil, uuid.Nil, apperror.Validation("invalid access request id", map[string]string{
			"reqID": "must be a valid UUID",
		})
	}
	return projectID, reqID, nil
}
