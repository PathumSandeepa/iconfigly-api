package change

import (
	"encoding/json"
	"net/http"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/impact"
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
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests/preview-impact", h.HandlePreviewImpact)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/change-requests", h.HandleListChanges)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests", h.HandleCreateChange)
	mux.HandleFunc("GET /api/v1/projects/{projectID}/change-requests/{changeID}", h.HandleGetChange)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests/{changeID}/submit", h.HandleSubmitDraft)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests/{changeID}/decisions", h.HandleApproveOrReject)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests/{changeID}/apply", h.HandleApplyChange)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests/{changeID}/rollback", h.HandleRollbackChange)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/change-requests/{changeID}/cancel", h.HandleCancelChange)
}

func (h *Handler) HandlePreviewImpact(w http.ResponseWriter, r *http.Request) {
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

	var cmd PreviewImpactCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, malformedJSONError())
		return
	}

	report, err := h.svc.PreviewImpact(r.Context(), actor, projectID, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*impact.ImpactReport]{Data: report})
}

func (h *Handler) HandleCreateChange(w http.ResponseWriter, r *http.Request) {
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

	idempotencyKey, err := httputil.ExtractIdempotencyKey(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	var cmd CreateChangeCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, malformedJSONError())
		return
	}

	cr, deduplicated, err := h.svc.CreateAndSubmit(r.Context(), actor, projectID, idempotencyKey, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	status := http.StatusCreated
	if deduplicated {
		status = http.StatusOK
	}
	httputil.WriteJSON(w, status, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func (h *Handler) HandleListChanges(w http.ResponseWriter, r *http.Request) {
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
	if filter.TargetID, err = parseOptionalUUIDQuery(r, "target_id"); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}
	if rawStatus := r.URL.Query().Get("status"); rawStatus != "" {
		st := ChangeStatus(rawStatus)
		if !IsValidChangeStatus(st) {
			httputil.WriteProblem(w, r, apperror.Validation("invalid status query parameter", map[string]string{
				"status": "unsupported change request status",
			}))
			return
		}
		filter.Status = &st
	}

	list, err := h.svc.ListChangeRequests(r.Context(), actor, projectID, filter)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*ChangeRequest]{Data: list})
}

func (h *Handler) HandleGetChange(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, changeID, err := parseProjectAndChangeID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	cr, err := h.svc.GetChangeRequest(r.Context(), actor, projectID, changeID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func (h *Handler) HandleSubmitDraft(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, changeID, err := parseProjectAndChangeID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	cr, err := h.svc.SubmitDraft(r.Context(), actor, projectID, changeID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func (h *Handler) HandleApproveOrReject(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, changeID, err := parseProjectAndChangeID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	var cmd DecisionCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, malformedJSONError())
		return
	}

	cr, err := h.svc.RecordApprovalDecision(r.Context(), actor, projectID, changeID, cmd.Decision, cmd.Comment)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func (h *Handler) HandleApplyChange(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, changeID, err := parseProjectAndChangeID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	cr, err := h.svc.ApplyChangeRequest(r.Context(), actor, projectID, changeID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func (h *Handler) HandleRollbackChange(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, changeID, err := parseProjectAndChangeID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	var cmd RollbackCmd
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			httputil.WriteProblem(w, r, malformedJSONError())
			return
		}
	}

	cr, err := h.svc.RollbackChangeRequest(r.Context(), actor, projectID, changeID, cmd.Reason)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func (h *Handler) HandleCancelChange(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	projectID, changeID, err := parseProjectAndChangeID(r)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	cr, err := h.svc.CancelChangeRequest(r.Context(), actor, projectID, changeID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*ChangeRequest]{Data: cr})
}

func parseProjectAndChangeID(r *http.Request) (uuid.UUID, uuid.UUID, error) {
	projectID, err := parseUUIDParam(r.PathValue("projectID"), "projectID", "invalid project id")
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	changeID, err := parseUUIDParam(r.PathValue("changeID"), "changeID", "invalid change request id")
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return projectID, changeID, nil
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

func malformedJSONError() error {
	return apperror.Validation("malformed JSON body", map[string]string{
		"body": "could not decode request body",
	})
}
