package secretref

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
	mux.HandleFunc("GET /api/v1/projects/{projectID}/secret-refs", h.HandleListSecretRefs)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/secret-refs", h.HandleCreateSecretRef)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/secret-refs/{secretRefID}/resolve", h.HandleResolveSecretRef)
}

func (h *Handler) HandleListSecretRefs(w http.ResponseWriter, r *http.Request) {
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

	var filter ListFilter
	if filter.EnvironmentID, err = parseOptionalUUIDQuery(r, "env_id"); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}
	if filter.ResourceID, err = parseOptionalUUIDQuery(r, "resource_id"); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}
	if filter.ServiceID, err = parseOptionalUUIDQuery(r, "service_id"); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	refs, err := h.svc.ListSecretRefs(r.Context(), actor, projectID, filter)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*SecretRef]{Data: refs})
}

func (h *Handler) HandleCreateSecretRef(w http.ResponseWriter, r *http.Request) {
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

	var cmd CreateSecretRefCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	ref, err := h.svc.CreateSecretRef(r.Context(), actor, projectID, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusCreated, httputil.Envelope[*SecretRef]{Data: ref})
}

func (h *Handler) HandleResolveSecretRef(w http.ResponseWriter, r *http.Request) {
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

	secretRefID, err := parseUUIDParam(r.PathValue("secretRefID"), "secretRefID", "invalid secret reference id")
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	resolved, err := h.svc.ResolveSecretRef(r.Context(), actor, projectID, secretRefID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ResolvedSecretDTO]{Data: resolved})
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

func parseOptionalUUIDQuery(r *http.Request, param string) (*uuid.UUID, error) {
	raw := r.URL.Query().Get(param)
	if raw == "" {
		return nil, nil
	}
	parsed, err := parseUUIDParam(raw, param, "invalid "+param+" query parameter")
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}
