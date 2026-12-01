package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakePinger struct {
	delay time.Duration
	err   error
}

func (f fakePinger) Ping(ctx context.Context) error {
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return f.err
}

type fakeNamedPinger struct {
	fakePinger
	name string
}

func (f fakeNamedPinger) Name() string {
	return f.name
}

func TestHandlerReportsLiveness(t *testing.T) {
	rec := httptest.NewRecorder()

	Handler(rec, httptest.NewRequest(http.MethodGet, "/health", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("unexpected content type %q", got)
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("expected JSON body: %v", err)
	}
	if body["status"] != "ok" || body["service"] != "iconfigly-api" || body["version"] == "" {
		t.Fatalf("unexpected body %v", body)
	}
}

func TestReadyHandlerReportsReadyWhenDatabaseAndSecretProviderRespond(t *testing.T) {
	rec := httptest.NewRecorder()

	ReadyHandler(
		fakePinger{},
		fakeNamedPinger{name: "OPENBAO"},
	)(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("expected JSON body: %v", err)
	}
	if body["status"] != "ready" || body["database"] != "connected" || body["secret_provider"] != "openbao:connected" {
		t.Fatalf("unexpected body %v", body)
	}
}

func TestReadyHandlerReturnsProblemWhenDatabaseFails(t *testing.T) {
	rec := httptest.NewRecorder()

	ReadyHandler(
		fakePinger{err: errors.New("connection refused")},
		fakeNamedPinger{name: "OPENBAO"},
	)(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("unexpected content type %q", got)
	}

	var problem map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("expected JSON body: %v", err)
	}
	if problem["status"] != float64(http.StatusServiceUnavailable) {
		t.Fatalf("unexpected problem %v", problem)
	}
	if problem["detail"] == "connection refused" {
		t.Fatal("driver error must not leak to the client")
	}
}

func TestReadyHandlerReturnsProblemWhenSecretProviderFails(t *testing.T) {
	rec := httptest.NewRecorder()

	ReadyHandler(
		fakePinger{},
		fakeNamedPinger{
			name:       "OPENBAO",
			fakePinger: fakePinger{err: errors.New("vault is sealed at http://openbao:8200")},
		},
	)(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("unexpected content type %q", got)
	}

	var problem map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("expected JSON body: %v", err)
	}
	if problem["status"] != float64(http.StatusServiceUnavailable) {
		t.Fatalf("unexpected problem %v", problem)
	}
	if problem["detail"] == "vault is sealed at http://openbao:8200" {
		t.Fatal("secret provider internal error must not leak to the client")
	}
}

func TestReadyHandlerPingsDependenciesConcurrently(t *testing.T) {
	rec := httptest.NewRecorder()
	start := time.Now()

	ReadyHandler(
		fakePinger{delay: 120 * time.Millisecond},
		fakeNamedPinger{name: "OPENBAO", fakePinger: fakePinger{delay: 120 * time.Millisecond}},
	)(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if elapsed >= 220*time.Millisecond {
		t.Fatalf("expected concurrent pings under 220ms, took %s", elapsed)
	}
}
