package secretprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
)

func TestOpenBaoProvider_ValidateRefAndConstructor(t *testing.T) {
	if _, err := NewOpenBaoProvider("", "tok", time.Second); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for empty baseURL, got %v", err)
	}
	if _, err := NewOpenBaoProvider("ftp://openbao:8200", "tok", time.Second); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for invalid scheme, got %v", err)
	}
	if _, err := NewOpenBaoProvider("http://openbao:8200", "", time.Second); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for empty token, got %v", err)
	}

	prov, err := NewOpenBaoProvider("http://openbao:8200/", "dev-token", 0)
	if err != nil {
		t.Fatalf("construct OpenBaoProvider: %v", err)
	}
	if prov.Name() != ProviderTypeOpenBao {
		t.Fatalf("Name() = %q, want %q", prov.Name(), ProviderTypeOpenBao)
	}
	if out := fmt.Sprintf("%v | %+v | %#v", prov, prov, prov); strings.Contains(out, "dev-token") {
		t.Fatalf("OpenBaoProvider leaked token in fmt output: %s", out)
	}

	ctx := context.Background()
	valid := []string{
		"openbao://secret/uat/payments-db#password",
		"openbao://secret/data/uat/payments-db#password",
		"openbao://database/creds/payments-db-readonly",
	}
	for _, uri := range valid {
		if err := prov.ValidateRef(ctx, uri); err != nil {
			t.Errorf("expected valid URI %q, got %v", uri, err)
		}
	}

	invalid := []string{
		"",
		"vault://secret/uat/payments-db#password",
		"openbao://database/creds/payments-db-readonly#password",
		"openbao://secret/uat/payments-db",
		"openbao://secret/uat/../prod/payments-db#password",
	}
	for _, uri := range invalid {
		if err := prov.ValidateRef(ctx, uri); !apperror.HasCode(err, apperror.CodeValidationFailed) {
			t.Errorf("expected validation error for %q, got %v", uri, err)
		}
	}
}

func TestOpenBaoProvider_Ping(t *testing.T) {
	healthy := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Vault-Token") != "test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if healthy {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"initialized":true,"sealed":false}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":true}`))
	}))
	defer srv.Close()

	prov, err := NewOpenBaoProvider(srv.URL, "test-token", 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}

	if err := prov.Ping(context.Background()); err != nil {
		t.Fatalf("expected healthy Ping, got %v", err)
	}

	healthy = false
	if err := prov.Ping(context.Background()); !apperror.HasCode(err, apperror.CodeInternal) {
		t.Fatalf("expected internal error when sealed, got %v", err)
	}
}

func TestOpenBaoProvider_KV2ResolveAndRotate(t *testing.T) {
	var mu sync.Mutex
	currentVersion := 1
	versions := map[int]map[string]any{
		1: {
			"username": "payments_uat",
			"password": "initial-uat-password",
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("missing Accept: application/json header")
		}
		if r.URL.Path != "/v1/secret/data/uat/payments-db" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodGet:
			ver := currentVersion
			if rawVer := r.URL.Query().Get("version"); rawVer == "1" {
				ver = 1
			}
			data, ok := versions[ver]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": data,
					"metadata": map[string]any{
						"version": ver,
					},
				},
			})
		case http.MethodPost:
			var req struct {
				Data map[string]any `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			currentVersion++
			versions[currentVersion] = req.Data
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"version": currentVersion,
				},
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	prov, err := NewOpenBaoProvider(srv.URL, "test-token", 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}

	ctx := context.Background()
	uri := "openbao://secret/uat/payments-db#password"

	resV1, err := prov.ResolveSecret(ctx, uri, 1)
	if err != nil {
		t.Fatalf("ResolveSecret v1: %v", err)
	}
	if resV1.Version != 1 || resV1.EngineType != EngineTypeKVV2 {
		t.Fatalf("unexpected resolved metadata: %+v", resV1)
	}
	if resV1.Value.Expose() != "initial-uat-password" {
		t.Fatalf("unexpected resolved secret value: %q", resV1.Value.Expose())
	}
	if strings.Contains(fmt.Sprintf("%+v", resV1), "initial-uat-password") {
		t.Fatal("ResolvedSecret leaked raw password in fmt output")
	}
	if resV1.Value.String() != redact.RedactedPlaceholder {
		t.Fatalf("expected String() = %q, got %q", redact.RedactedPlaceholder, resV1.Value.String())
	}

	newVer, err := prov.RotateSecret(ctx, uri, nil)
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if newVer != 2 {
		t.Fatalf("expected rotated version 2, got %d", newVer)
	}

	resV2, err := prov.ResolveSecret(ctx, uri, 2)
	if err != nil {
		t.Fatalf("ResolveSecret v2: %v", err)
	}
	if resV2.Version != 2 || len(resV2.Value.Expose()) != rotatedSecretLength || resV2.Value.Expose() == "initial-uat-password" {
		t.Fatalf("unexpected rotated secret v2: version=%d len=%d", resV2.Version, len(resV2.Value.Expose()))
	}

	// Sibling field must be preserved on rotation.
	userRes, err := prov.ResolveSecret(ctx, "openbao://secret/uat/payments-db#username", 2)
	if err != nil {
		t.Fatalf("ResolveSecret sibling username: %v", err)
	}
	if userRes.Value.Expose() != "payments_uat" {
		t.Fatalf("expected sibling username preserved, got %q", userRes.Value.Expose())
	}
}

func TestOpenBaoProvider_DynamicLeaseIssueAndRevoke(t *testing.T) {
	var revokedLeaseID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "test-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/database/creds/payments-db-readonly":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease_id":       "database/creds/payments-db-readonly/abc123",
				"lease_duration": 1800,
				"data": map[string]any{
					"username": "v-token-payments-r-x82k",
					"password": "ephemeral-db-password-999",
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sys/leases/revoke":
			var body struct {
				LeaseID string `json:"lease_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			revokedLeaseID = body.LeaseID
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prov, err := NewOpenBaoProvider(srv.URL, "test-token", 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}

	ctx := context.Background()
	lease, err := prov.IssueDynamicLease(ctx, "openbao://database/creds/payments-db-readonly", 30*time.Minute)
	if err != nil {
		t.Fatalf("IssueDynamicLease: %v", err)
	}
	if lease.LeaseID != "database/creds/payments-db-readonly/abc123" ||
		lease.Username != "v-token-payments-r-x82k" ||
		lease.Password.Expose() != "ephemeral-db-password-999" ||
		lease.TTLSeconds != 1800 {
		t.Fatalf("unexpected dynamic lease: %+v", lease)
	}
	if strings.Contains(fmt.Sprintf("%+v", lease), "ephemeral-db-password-999") {
		t.Fatal("DynamicLease leaked password in fmt output")
	}

	if err := prov.RevokeLease(ctx, lease.LeaseID); err != nil {
		t.Fatalf("RevokeLease: %v", err)
	}
	if revokedLeaseID != lease.LeaseID {
		t.Fatalf("revokedLeaseID = %q, want %q", revokedLeaseID, lease.LeaseID)
	}
}

func TestOpenBaoProvider_ErrorTranslation(t *testing.T) {
	const sensitiveUpstreamMsg = "internal-upstream-token-leak-do-not-echo"
	statusToReturn := http.StatusNotFound

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusToReturn == 0 {
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(statusToReturn)
		_, _ = w.Write([]byte(`{"errors":["` + sensitiveUpstreamMsg + `"]}`))
	}))
	defer srv.Close()

	prov, err := NewOpenBaoProvider(srv.URL, "test-token", 50*time.Millisecond)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}
	ctx := context.Background()
	uri := "openbao://secret/prod/payments-db#password"

	cases := []struct {
		name     string
		status   int
		wantCode apperror.Code
	}{
		{name: "404 maps to NOT_FOUND", status: http.StatusNotFound, wantCode: apperror.CodeNotFound},
		{name: "403 maps to FORBIDDEN", status: http.StatusForbidden, wantCode: apperror.CodeForbidden},
		{name: "400 maps to VALIDATION_FAILED", status: http.StatusBadRequest, wantCode: apperror.CodeValidationFailed},
		{name: "500 maps to INTERNAL", status: http.StatusInternalServerError, wantCode: apperror.CodeInternal},
		{name: "timeout maps to INTERNAL", status: 0, wantCode: apperror.CodeInternal},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			statusToReturn = tc.status
			_, callErr := prov.ResolveSecret(ctx, uri, 1)
			if !apperror.HasCode(callErr, tc.wantCode) {
				t.Fatalf("expected error code %s, got %v", tc.wantCode, callErr)
			}
			if strings.Contains(callErr.Error(), sensitiveUpstreamMsg) {
				t.Fatalf("error echoed upstream response body: %v", callErr)
			}
		})
	}
}

func TestProviderRegistry_Routing(t *testing.T) {
	mockProv := NewMockProvider()
	openbaoProv, err := NewOpenBaoProvider("http://openbao:8200", "tok", time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}

	reg := NewRegistry(ProviderTypeOpenBao, openbaoProv, mockProv)

	if reg.Name() != ProviderTypeOpenBao {
		t.Fatalf("Registry.Name() = %q, want %q", reg.Name(), ProviderTypeOpenBao)
	}

	gotMock, err := reg.ForType("mock")
	if err != nil || gotMock.Name() != ProviderTypeMock {
		t.Fatalf("ForType(mock) = (%v, %v), want MOCK", gotMock, err)
	}

	gotBao, err := reg.ForType("OPENBAO")
	if err != nil || gotBao.Name() != ProviderTypeOpenBao {
		t.Fatalf("ForType(OPENBAO) = (%v, %v), want OPENBAO", gotBao, err)
	}

	gotDefault, err := reg.ForType("")
	if err != nil || gotDefault.Name() != ProviderTypeOpenBao {
		t.Fatalf("ForType('') = (%v, %v), want OPENBAO", gotDefault, err)
	}

	if _, err := reg.ForType("AWS_SECRETS_MANAGER"); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for unknown provider, got %v", err)
	}
}

func TestOpenBaoProvider_LiveContainerIntegration(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("ICONFIGLY_OPENBAO_ADDR"))
	token := strings.TrimSpace(os.Getenv("ICONFIGLY_OPENBAO_TOKEN"))
	if addr == "" || token == "" {
		t.Skip("ICONFIGLY_OPENBAO_ADDR / ICONFIGLY_OPENBAO_TOKEN not set; skipping live OpenBao integration test")
	}

	prov, err := NewOpenBaoProvider(addr, token, 5*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}

	ctx := context.Background()
	if err := prov.Ping(ctx); err != nil {
		t.Fatalf("live OpenBao Ping failed: %v", err)
	}

	resolved, err := prov.ResolveSecret(ctx, "openbao://secret/dev/payments-db#password", 1)
	if err != nil {
		t.Fatalf("live OpenBao ResolveSecret failed: %v", err)
	}
	if resolved.Version < 1 || resolved.Value.IsEmpty() {
		t.Fatalf("expected non-empty resolved dev secret, got version=%d empty=%v", resolved.Version, resolved.Value.IsEmpty())
	}

	lease, err := prov.IssueDynamicLease(ctx, "openbao://database/creds/payments-db-readonly", 5*time.Minute)
	if err != nil {
		t.Fatalf("live OpenBao IssueDynamicLease failed: %v", err)
	}
	if lease.LeaseID == "" || lease.Username == "" || lease.Password.IsEmpty() {
		t.Fatalf("expected complete dynamic lease, got %+v", lease)
	}

	if err := prov.RevokeLease(ctx, lease.LeaseID); err != nil {
		t.Fatalf("live OpenBao RevokeLease failed: %v", err)
	}
}
