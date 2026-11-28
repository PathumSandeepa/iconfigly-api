package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PathumSandeepa/iconfigly-api/internal/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newTestServer(t *testing.T) (*http.Server, *bytes.Buffer) {
	t.Helper()

	pool, err := pgxpool.New(context.Background(), "postgres://user:pass@127.0.0.1:1/db?sslmode=disable")
	if err != nil {
		t.Fatalf("create lazy pool: %v", err)
	}
	t.Cleanup(pool.Close)

	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))

	return New(config.Config{Port: "8080"}, pool, logger), &logs
}

func TestNewListensOnConfiguredPort(t *testing.T) {
	srv, _ := newTestServer(t)

	if srv.Addr != ":8080" {
		t.Fatalf("expected :8080, got %s", srv.Addr)
	}
	if srv.ReadHeaderTimeout == 0 {
		t.Fatal("expected a read header timeout to protect against slow clients")
	}
}

func TestHealthRouteIsRegisteredWithRequestID(t *testing.T) {
	srv, logs := newTestServer(t)
	rec := httptest.NewRecorder()

	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("expected the request id middleware to set X-Request-ID")
	}
	if !strings.Contains(logs.String(), `"path":"/health"`) {
		t.Fatalf("expected the logger middleware to log the request, got %s", logs.String())
	}
}

func TestReadyRouteReturns503WhenDatabaseIsDown(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := httptest.NewRecorder()

	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("unexpected content type %q", got)
	}
}

func TestAuditRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recList := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs", nil))
	if recList.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for missing organization_id on list route, got %d", recList.Code)
	}

	recVerify := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recVerify, httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs/verify", nil))
	if recVerify.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for missing organization_id on verify route, got %d", recVerify.Code)
	}
}

func TestAccessRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recBindings := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recBindings, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/access/bindings", nil))
	if recBindings.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on access bindings, got %d", recBindings.Code)
	}

	recInspect := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recInspect, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/access/inspect", nil))
	if recInspect.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on access inspect, got %d", recInspect.Code)
	}

	recTempAccess := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recTempAccess, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/access-requests", nil))
	if recTempAccess.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on access-requests, got %d", recTempAccess.Code)
	}
}

func TestAuthAndUserRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recMe := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recMe, httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil))
	if recMe.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/auth/me, got %d", recMe.Code)
	}

	recUsers := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recUsers, httptest.NewRequest(http.MethodGet, "/api/v1/users", nil))
	if recUsers.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/users, got %d", recUsers.Code)
	}

	recTokens := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recTokens, httptest.NewRequest(http.MethodGet, "/api/v1/auth/tokens", nil))
	if recTokens.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/auth/tokens, got %d", recTokens.Code)
	}
}

func TestTeamRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recTeams := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recTeams, httptest.NewRequest(http.MethodGet, "/api/v1/teams", nil))
	if recTeams.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/teams, got %d", recTeams.Code)
	}

	recTeamDetail := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recTeamDetail, httptest.NewRequest(http.MethodGet, "/api/v1/teams/0192e226-9f44-7f1b-a951-8728d48bb789", nil))
	if recTeamDetail.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/teams/{teamID}, got %d", recTeamDetail.Code)
	}
}

func TestProjectAndEnvironmentRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recProjects := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recProjects, httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil))
	if recProjects.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/projects, got %d", recProjects.Code)
	}

	recEnvs := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recEnvs, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/environments", nil))
	if recEnvs.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on /api/v1/projects/{projectID}/environments, got %d", recEnvs.Code)
	}
}

func TestServiceResourceAndBindingRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recServices := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recServices, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/services", nil))
	if recServices.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on services, got %d", recServices.Code)
	}

	recContext := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recContext, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/services/payment-svc/context", nil))
	if recContext.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on service context, got %d", recContext.Code)
	}

	recResources := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recResources, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/resources", nil))
	if recResources.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on resources, got %d", recResources.Code)
	}

	recGraph := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recGraph, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/graph", nil))
	if recGraph.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on project topology graph, got %d", recGraph.Code)
	}
}

func TestConfigRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recList := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/configs?service_id=0192e226-9f44-7f1b-a951-8728d48bb789&env_id=0192e226-9f44-7f1b-a951-8728d48bb789", nil))
	if recList.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on configs list, got %d", recList.Code)
	}

	recVersions := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recVersions, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/configs/0192e226-9f44-7f1b-a951-8728d48bb789/versions", nil))
	if recVersions.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on config versions, got %d", recVersions.Code)
	}

	recCompare := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recCompare, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/configs/compare", nil))
	if recCompare.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on configs compare, got %d", recCompare.Code)
	}
}

func TestSecretRefRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recList := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/secret-refs", nil))
	if recList.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on secret-refs list, got %d", recList.Code)
	}

	recResolve := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recResolve, httptest.NewRequest(http.MethodPost, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/secret-refs/0192e226-9f44-7f1b-a951-8728d48bb789/resolve", nil))
	if recResolve.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on secret-ref resolve, got %d", recResolve.Code)
	}
}

func TestChangeRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recList := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/change-requests", nil))
	if recList.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on change-requests list, got %d", recList.Code)
	}

	recPreview := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recPreview, httptest.NewRequest(http.MethodPost, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/change-requests/preview-impact", nil))
	if recPreview.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on preview-impact, got %d", recPreview.Code)
	}
}

func TestNotificationRoutesAreRegistered(t *testing.T) {
	srv, _ := newTestServer(t)

	recRules := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recRules, httptest.NewRequest(http.MethodGet, "/api/v1/projects/0192e226-9f44-7f1b-a951-8728d48bb789/notification-rules", nil))
	if recRules.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on notification-rules, got %d", recRules.Code)
	}

	recInbox := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recInbox, httptest.NewRequest(http.MethodGet, "/api/v1/notifications", nil))
	if recInbox.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on notifications inbox, got %d", recInbox.Code)
	}

	recReadAll := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recReadAll, httptest.NewRequest(http.MethodPost, "/api/v1/notifications/read-all", nil))
	if recReadAll.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request on notifications read-all, got %d", recReadAll.Code)
	}
}

func TestUnknownRouteReturns404(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := httptest.NewRecorder()

	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestNewRuntimeAndWorkersInitializeCleanly(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://user:pass@127.0.0.1:1/db?sslmode=disable")
	if err != nil {
		t.Fatalf("create lazy pool: %v", err)
	}
	defer pool.Close()

	cfg := config.Config{
		Port:         "8080",
		MasterKeyHex: strings.Repeat("a", 64),
	}

	rt, err := NewRuntime(cfg, pool, slog.Default())
	if err != nil {
		t.Fatalf("NewRuntime failed: %v", err)
	}
	if rt.HTTPServer == nil || rt.OutboxWorker == nil || rt.ExpiryWorker == nil {
		t.Fatalf("expected HTTPServer, OutboxWorker, and ExpiryWorker to be initialized")
	}

	outboxW, expiryW, err := NewWorkers(cfg, pool, slog.Default())
	if err != nil {
		t.Fatalf("NewWorkers failed: %v", err)
	}
	if outboxW == nil || expiryW == nil {
		t.Fatal("expected non-nil workers from NewWorkers")
	}

	if _, _, err := NewWorkers(config.Config{MasterKeyHex: "bad-hex"}, pool, slog.Default()); err == nil {
		t.Fatal("expected error for invalid MasterKeyHex in strict mode")
	}
}
