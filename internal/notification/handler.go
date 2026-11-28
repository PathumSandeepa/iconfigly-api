package notification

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
	mux.HandleFunc("GET /api/v1/projects/{projectID}/notification-rules", h.HandleListRules)
	mux.HandleFunc("POST /api/v1/projects/{projectID}/notification-rules", h.HandleCreateRule)
	mux.HandleFunc("DELETE /api/v1/projects/{projectID}/notification-rules/{ruleID}", h.HandleDeleteRule)

	mux.HandleFunc("GET /api/v1/notifications", h.HandleListInbox)
	mux.HandleFunc("PATCH /api/v1/notifications/{notificationID}/read", h.HandleMarkRead)
	mux.HandleFunc("POST /api/v1/notifications/read-all", h.HandleMarkAllRead)
}

func (h *Handler) HandleListRules(w http.ResponseWriter, r *http.Request) {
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

	rules, err := h.svc.ListRules(r.Context(), actor, projectID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[[]*NotificationRule]{Data: rules})
}

func (h *Handler) HandleCreateRule(w http.ResponseWriter, r *http.Request) {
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

	var cmd CreateRuleCmd
	if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("malformed JSON body", map[string]string{
			"body": "could not decode request body",
		}))
		return
	}

	rule, err := h.svc.CreateRule(r.Context(), actor, projectID, cmd)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusCreated, httputil.Envelope[*NotificationRule]{Data: rule})
}

func (h *Handler) HandleDeleteRule(w http.ResponseWriter, r *http.Request) {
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

	ruleID, err := uuid.Parse(r.PathValue("ruleID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid rule id", map[string]string{
			"ruleID": "must be a valid UUID",
		}))
		return
	}

	if err := h.svc.DeleteRule(r.Context(), actor, projectID, ruleID); err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleListInbox(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	unreadOnly := r.URL.Query().Get("unread_only") == "true"
	inbox, err := h.svc.ListInbox(r.Context(), actor, unreadOnly, 50)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*InboxResponse]{Data: inbox})
}

func (h *Handler) HandleMarkRead(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	notificationID, err := uuid.Parse(r.PathValue("notificationID"))
	if err != nil {
		httputil.WriteProblem(w, r, apperror.Validation("invalid notification id", map[string]string{
			"notificationID": "must be a valid UUID",
		}))
		return
	}

	n, err := h.svc.MarkRead(r.Context(), actor, notificationID)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[*InAppNotification]{Data: n})
}

func (h *Handler) HandleMarkAllRead(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	count, err := h.svc.MarkAllRead(r.Context(), actor)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[map[string]int]{
		Data: map[string]int{"marked_read": count},
	})
}
