package configitem

import (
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
	mux.HandleFunc("GET /api/v1/projects/{projectID}/configs", h.HandleListConfigs)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/configs/{configItemID}/versions", h.HandleGetVersionHistory)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/configs/compare", h.HandleCompareEnvironments)
}

func (h *Handler) HandleListConfigs(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, err := parseUUIDParam(r.PathValue("projectID"), "projectID", "invalid project id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	serviceID, err := parseRequiredUUIDQuery(r, "service_id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	envID, err := parseRequiredUUIDQuery(r, "env_id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	items, err := h.svc.ListServiceConfigs(r.Context(), actor, projectID, serviceID, envID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*ConfigItem]{Data: items})
}

func (h *Handler) HandleGetVersionHistory(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, err := parseUUIDParam(r.PathValue("projectID"), "projectID", "invalid project id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	configItemID, err := parseUUIDParam(r.PathValue("configItemID"), "configItemID", "invalid config item id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	versions, err := h.svc.GetKeyVersionHistory(r.Context(), actor, projectID, configItemID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*ConfigVersion]{Data: versions})
}

func (h *Handler) HandleCompareEnvironments(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, err := parseUUIDParam(r.PathValue("projectID"), "projectID", "invalid project id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	serviceID, err := parseRequiredUUIDQuery(r, "service_id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	baseEnvID, err := parseRequiredUUIDQuery(r, "base_env_id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	compareEnvID, err := parseRequiredUUIDQuery(r, "compare_env_id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	result, err := h.svc.CompareEnvironments(r.Context(), actor, projectID, serviceID, baseEnvID, compareEnvID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*EnvironmentComparisonResult]{Data: result})
}

func parseUUIDParam(raw, field, message string) (uuid.UUID, error) {
	parsed, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, apperror.Validation(message, map[string]string{
			field: "must be a valid UUID",
		})
	}
	return parsed, nil
}

func parseRequiredUUIDQuery(r *http.Request, param string) (uuid.UUID, error) {
	raw := r.URL.Query().Get(param)
	if raw == "" {
		return uuid.Nil, apperror.Validation("missing required query parameter", map[string]string{
			param: "is required",
		})
	}
	return parseUUIDParam(raw, param, "invalid "+param+" query parameter")
}
