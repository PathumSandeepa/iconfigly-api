package runtime

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
	"github.com/google/uuid"
)

type RuntimeBundleResponse struct {
	ServiceID       uuid.UUID                 `json:"service_id"`
	EnvironmentID   uuid.UUID                 `json:"environment_id"`
	ProjectSlug     string                    `json:"project_slug"`
	ServiceSlug     string                    `json:"service_slug"`
	EnvironmentSlug string                    `json:"environment_slug"`
	ETag            string                    `json:"etag"`
	VersionVector   VersionVector             `json:"version_vector"`
	Configs         map[string]string         `json:"configs"`
	Resources       map[string]map[string]any `json:"resources"`
	Secrets         map[string]string         `json:"secrets"`
	FlatEnv         map[string]string         `json:"flat_env"`
	GeneratedAt     time.Time                 `json:"generated_at"`
}

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/runtime/bundle", h.HandleGetRuntimeBundle)
}

func (h *Handler) HandleGetRuntimeBundle(w http.ResponseWriter, r *http.Request) {
	actor, ok := access.ActorFromContext(r.Context())
	if !ok {
		httputil.WriteProblem(w, r, apperror.Unauthorized("authentication required"))
		return
	}

	resolveSecrets := false
	if rawResolve := strings.TrimSpace(r.URL.Query().Get("resolve_secrets")); rawResolve != "" {
		parsed, err := strconv.ParseBool(rawResolve)
		if err != nil {
			httputil.WriteProblem(w, r, apperror.Validation("invalid resolve_secrets parameter", map[string]string{
				"resolve_secrets": "must be a boolean",
			}))
			return
		}
		resolveSecrets = parsed
	}

	ifNoneMatch := r.Header.Get("If-None-Match")
	query := BundleQuery{
		Project:        r.URL.Query().Get("project"),
		Service:        r.URL.Query().Get("service"),
		Environment:    r.URL.Query().Get("env"),
		ResolveSecrets: resolveSecrets,
		IfNoneMatch:    ifNoneMatch,
	}

	bundle, notModified, err := h.svc.AssembleBundle(r.Context(), actor, query)
	if err != nil {
		httputil.WriteProblem(w, r, err)
		return
	}

	if notModified {
		if etagHeader := resolveNotModifiedETag(ifNoneMatch); etagHeader != "" {
			w.Header().Set("ETag", etagHeader)
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("ETag", FormatHTTPETag(bundle.ETag))
	w.Header().Set("Cache-Control", "private, no-store")

	response := RuntimeBundleResponse{
		ServiceID:       bundle.ServiceID,
		EnvironmentID:   bundle.EnvironmentID,
		ProjectSlug:     bundle.ProjectSlug,
		ServiceSlug:     bundle.ServiceSlug,
		EnvironmentSlug: bundle.EnvironmentSlug,
		ETag:            bundle.ETag,
		VersionVector:   bundle.VersionVector,
		Configs:         bundle.Configs,
		Resources:       bundle.Resources,
		Secrets:         exposeSecretMap(bundle.Secrets),
		FlatEnv:         exposeSecretMap(bundle.FlatEnv),
		GeneratedAt:     bundle.GeneratedAt,
	}

	httputil.WriteJSON(w, http.StatusOK, httputil.Envelope[RuntimeBundleResponse]{Data: response})
}

func exposeSecretMap(input map[string]redact.SecretString) map[string]string {
	out := make(map[string]string, len(input))
	for k, v := range input {
		out[k] = v.Expose()
	}
	return out
}

func resolveNotModifiedETag(ifNoneMatch string) string {
	trimmed := strings.TrimSpace(ifNoneMatch)
	if trimmed == "" || trimmed == "*" || strings.Contains(trimmed, ",") {
		return ""
	}
	return FormatHTTPETag(stripETagQuotes(trimmed))
}
