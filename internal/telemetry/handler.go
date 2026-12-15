package telemetry

import (
	"encoding/json"
	"net/http"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/google/uuid"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/telemetry/heartbeat", h.HandleHeartbeat)
	mux.HandleFunc("POST /api/v1/telemetry/deregister", h.HandleDeregister)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/services/{serviceSlug}/fleet", h.HandleGetServiceFleet)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/change-requests/{changeID}/rollouts", h.HandleGetChangeRollouts)
}

func (h *Handler) HandleHeartbeat(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	var cmd HeartbeatCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	resp, err := h.svc.RecordHeartbeat(r.Context(), actor, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*HeartbeatResponse]{Data: resp})
}

func (h *Handler) HandleDeregister(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	var cmd DeregisterCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	if err := h.svc.DeregisterInstance(r.Context(), actor, cmd); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleGetServiceFleet(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	serviceSlug := r.PathValue("serviceSlug")
	envSlug := r.URL.Query().Get("env")

	summary, err := h.svc.GetServiceFleetSummary(r.Context(), actor, projectID, serviceSlug, envSlug)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*FleetSummary]{Data: summary})
}

func (h *Handler) HandleGetChangeRollouts(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, err := uuid.Parse(r.PathValue("projectID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid project id", map[string]string{
			"projectID": "must be a valid UUID",
		}))
		return
	}

	changeID, err := uuid.Parse(r.PathValue("changeID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid change request id", map[string]string{
			"changeID": "must be a valid UUID",
		}))
		return
	}

	rollouts, err := h.svc.GetChangeRolloutProgress(r.Context(), actor, projectID, changeID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*ServiceRolloutView]{Data: rollouts})
}
