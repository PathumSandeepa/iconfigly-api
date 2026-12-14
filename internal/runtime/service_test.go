package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
	"github.com/google/uuid"
)

type fakeRuntimeRepo struct {
	target          *ResolvedTarget
	targetErr       error
	versionVector   VersionVector
	versionErr      error
	configs         map[string]string
	configsErr      error
	resources       []ResourceBindingEnv
	resourcesErr    error
	secretRefs      []AttachedSecretRef
	secretRefsErr   error
	listConfigsHit  int
	listResHit      int
	listSecretsHit  int
}

func (f *fakeRuntimeRepo) ResolveTarget(_ context.Context, _ uuid.UUID, _, _, _ string) (*ResolvedTarget, error) {
	if f.targetErr != nil {
		return nil, f.targetErr
	}
	return f.target, nil
}

func (f *fakeRuntimeRepo) GetVersionVector(_ context.Context, _, _, _, _ uuid.UUID) (VersionVector, error) {
	if f.versionErr != nil {
		return VersionVector{}, f.versionErr
	}
	return f.versionVector, nil
}

func (f *fakeRuntimeRepo) ListActiveConfigs(_ context.Context, _, _, _, _ uuid.UUID) (map[string]string, error) {
	f.listConfigsHit++
	if f.configsErr != nil {
		return nil, f.configsErr
	}
	return f.configs, nil
}

func (f *fakeRuntimeRepo) ListBoundResources(_ context.Context, _, _, _ uuid.UUID) ([]ResourceBindingEnv, error) {
	f.listResHit++
	if f.resourcesErr != nil {
		return nil, f.resourcesErr
	}
	return f.resources, nil
}

func (f *fakeRuntimeRepo) ListAttachedSecretRefs(_ context.Context, _, _, _, _ uuid.UUID) ([]AttachedSecretRef, error) {
	f.listSecretsHit++
	if f.secretRefsErr != nil {
		return nil, f.secretRefsErr
	}
	return f.secretRefs, nil
}

type fakeAuthorizer struct {
	allowedVerbs map[access.PermissionVerb]bool
}

func (f *fakeAuthorizer) Require(_ context.Context, _ access.Actor, verb access.PermissionVerb, targetScope access.Scope) error {
	if f.allowedVerbs[verb] {
		return nil
	}
	return apperror.Forbidden(fmt.Sprintf("actor lacks %s on %s", verb, targetScope.Type))
}

type fakeSecretProvider struct {
	values     map[string]string
	resolveHit int
}

func (f *fakeSecretProvider) Name() string {
	return secretprovider.ProviderTypeOpenBao
}

func (f *fakeSecretProvider) Ping(_ context.Context) error {
	return nil
}

func (f *fakeSecretProvider) ValidateRef(_ context.Context, _ string) error {
	return nil
}

func (f *fakeSecretProvider) ResolveSecret(_ context.Context, secretURI string, versionHint int) (*secretprovider.ResolvedSecret, error) {
	f.resolveHit++
	val, ok := f.values[secretURI]
	if !ok {
		return nil, apperror.NotFound("secret")
	}
	return &secretprovider.ResolvedSecret{
		Value:      redact.NewSecretString(val),
		Version:    versionHint,
		EngineType: secretprovider.EngineTypeKVV2,
	}, nil
}

func (f *fakeSecretProvider) RotateSecret(_ context.Context, _ string, _ map[string]string) (int, error) {
	return 0, nil
}

func (f *fakeSecretProvider) IssueDynamicLease(_ context.Context, _ string, _ time.Duration) (*secretprovider.DynamicLease, error) {
	return nil, nil
}

func (f *fakeSecretProvider) RevokeLease(_ context.Context, _ string) error {
	return nil
}

type fakeAuditRecorder struct {
	entries []audit.RecordCmd
}

func (f *fakeAuditRecorder) Record(_ context.Context, cmd audit.RecordCmd) (*audit.AuditEntry, error) {
	f.entries = append(f.entries, cmd)
	return &audit.AuditEntry{
		ID:             uuid.New(),
		OrganizationID: cmd.OrganizationID,
		Action:         cmd.Action,
		TargetType:     cmd.TargetType,
		TargetID:       cmd.TargetID,
		Metadata:       cmd.Metadata,
	}, nil
}

func newTestFixture() (*fakeRuntimeRepo, *fakeAuthorizer, *fakeSecretProvider, *fakeAuditRecorder, access.Actor) {
	orgID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb701")
	projID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb702")
	svcID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb703")
	envID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb704")
	resID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb705")
	userID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb706")

	repo := &fakeRuntimeRepo{
		target: &ResolvedTarget{
			OrganizationID:  orgID,
			ProjectID:       projID,
			ProjectSlug:     "core-banking",
			ServiceID:       svcID,
			ServiceSlug:     "payment-service",
			EnvironmentID:   envID,
			EnvironmentSlug: "uat",
		},
		versionVector: VersionVector{
			ConfigVersion: 14,
			ResourceVersions: map[string]int{
				"payments-db":   2,
				"payment-cache": 1,
			},
			SecretVersions: map[string]int{
				"DB_PASSWORD":      2,
				"REDIS_AUTH_TOKEN": 1,
			},
		},
		configs: map[string]string{
			"LOG_LEVEL":           "info",
			"PAYMENT_RETRY_COUNT": "3",
		},
		resources: []ResourceBindingEnv{
			{
				ResourceID:   resID,
				Slug:         "payments-db",
				ResourceType: "POSTGRES",
				AccessMode:   "READ_WRITE",
				Version:      2,
				ConnectionMetadata: map[string]any{
					"host":          "postgres",
					"port":          float64(5432),
					"database_name": "iconfigly",
					"ssl_enabled":   false,
				},
			},
		},
		secretRefs: []AttachedSecretRef{
			{
				ID:           uuid.New(),
				ResourceID:   &resID,
				RefKey:       "DB_PASSWORD",
				ProviderType: secretprovider.ProviderTypeOpenBao,
				EngineType:   secretprovider.EngineTypeKVV2,
				SecretURI:    "openbao://secret/uat/payments-db#password",
				VersionHint:  2,
			},
			{
				ID:           uuid.New(),
				ServiceID:    &svcID,
				RefKey:       "DYNAMIC_RO_DB",
				ProviderType: secretprovider.ProviderTypeOpenBao,
				EngineType:   secretprovider.EngineTypeDatabaseDynamic,
				SecretURI:    "openbao://database/creds/payments-db-readonly",
				VersionHint:  1,
			},
		},
	}

	authz := &fakeAuthorizer{
		allowedVerbs: map[access.PermissionVerb]bool{
			access.VerbConfigRead:       true,
			access.VerbSecretRefResolve: true,
		},
	}

	prov := &fakeSecretProvider{
		values: map[string]string{
			"openbao://secret/uat/payments-db#password": "super-secret-uat-pw",
		},
	}

	auditRec := &fakeAuditRecorder{}
	actor := access.Actor{
		UserID:         userID,
		OrganizationID: orgID,
		Email:          "lead@iconfigly.dev",
		ClientIP:       "127.0.0.1",
	}

	return repo, authz, prov, auditRec, actor
}

func TestComputeETagDeterministicAndVersionSensitive(t *testing.T) {
	svcID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb703")
	envID := uuid.MustParse("0192e226-9f44-7f1b-a951-8728d48bb704")

	b1 := RuntimeBundle{
		ServiceID:     svcID,
		EnvironmentID: envID,
		VersionVector: VersionVector{
			ConfigVersion: 5,
			ResourceVersions: map[string]int{
				"payments-db":   2,
				"payment-cache": 1,
			},
			SecretVersions: map[string]int{
				"DB_PASSWORD": 3,
				"API_TOKEN":   1,
			},
		},
	}

	b2 := RuntimeBundle{
		ServiceID:     svcID,
		EnvironmentID: envID,
		VersionVector: VersionVector{
			ConfigVersion: 5,
			ResourceVersions: map[string]int{
				"payment-cache": 1,
				"payments-db":   2,
			},
			SecretVersions: map[string]int{
				"API_TOKEN":   1,
				"DB_PASSWORD": 3,
			},
		},
	}

	etag1 := b1.ComputeETag()
	etag2 := b2.ComputeETag()
	if !strings.HasPrefix(etag1, "sha256:") || len(etag1) != 71 {
		t.Fatalf("unexpected ETag format: %q", etag1)
	}
	if etag1 != etag2 {
		t.Fatalf("expected deterministic ETag, got %q != %q", etag1, etag2)
	}

	b2.VersionVector.SecretVersions["DB_PASSWORD"] = 4
	if b2.ComputeETag() == etag1 {
		t.Fatal("expected ETag to change when secret version changes")
	}
}

func TestAssembleBundleIfNoneMatchShortCircuitsBeforeOpenBao(t *testing.T) {
	repo, authz, prov, auditRec, actor := newTestFixture()
	svc := NewService(repo, authz, prov, auditRec)

	expectedETag := ComputeVersionVectorETag(repo.target.ServiceID, repo.target.EnvironmentID, repo.versionVector)

	bundle, notModified, err := svc.AssembleBundle(context.Background(), actor, BundleQuery{
		Project:        "core-banking",
		Service:        "payment-service",
		Environment:    "uat",
		ResolveSecrets: true,
		IfNoneMatch:    FormatHTTPETag(expectedETag),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !notModified {
		t.Fatal("expected notModified=true when If-None-Match matches")
	}
	if bundle != nil {
		t.Fatalf("expected nil bundle on 304 short-circuit, got %+v", bundle)
	}
	if repo.listConfigsHit != 0 || repo.listResHit != 0 || repo.listSecretsHit != 0 {
		t.Fatalf("expected short-circuit before fetching configs/resources/secrets, hits=(%d,%d,%d)", repo.listConfigsHit, repo.listResHit, repo.listSecretsHit)
	}
	if prov.resolveHit != 0 {
		t.Fatalf("expected OpenBao provider not to be called on ETag match, got %d calls", prov.resolveHit)
	}
	if len(auditRec.entries) != 0 {
		t.Fatalf("expected no audit entry on 304 short-circuit, got %d", len(auditRec.entries))
	}
}

func TestAssembleBundleNormalizesEnvRedactsSecretsAndAudits(t *testing.T) {
	repo, authz, prov, auditRec, actor := newTestFixture()
	svc := NewService(repo, authz, prov, auditRec)

	bundle, notModified, err := svc.AssembleBundle(context.Background(), actor, BundleQuery{
		Project:        "core-banking",
		Service:        "payment-service",
		Environment:    "uat",
		ResolveSecrets: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if notModified {
		t.Fatal("expected notModified=false")
	}

	if bundle.FlatEnv["PAYMENTS_DB_HOST"].Expose() != "postgres" {
		t.Fatalf("expected PAYMENTS_DB_HOST=postgres, got %q", bundle.FlatEnv["PAYMENTS_DB_HOST"].Expose())
	}
	if bundle.FlatEnv["PAYMENTS_DB_PORT"].Expose() != "5432" {
		t.Fatalf("expected PAYMENTS_DB_PORT=5432, got %q", bundle.FlatEnv["PAYMENTS_DB_PORT"].Expose())
	}
	if bundle.FlatEnv["PAYMENTS_DB_DATABASE_NAME"].Expose() != "iconfigly" {
		t.Fatalf("expected PAYMENTS_DB_DATABASE_NAME=iconfigly, got %q", bundle.FlatEnv["PAYMENTS_DB_DATABASE_NAME"].Expose())
	}
	if bundle.FlatEnv["PAYMENTS_DB_SSL_ENABLED"].Expose() != "false" {
		t.Fatalf("expected PAYMENTS_DB_SSL_ENABLED=false, got %q", bundle.FlatEnv["PAYMENTS_DB_SSL_ENABLED"].Expose())
	}
	if bundle.FlatEnv["LOG_LEVEL"].Expose() != "info" {
		t.Fatalf("expected LOG_LEVEL=info, got %q", bundle.FlatEnv["LOG_LEVEL"].Expose())
	}
	if bundle.Secrets["DB_PASSWORD"].Expose() != "super-secret-uat-pw" {
		t.Fatalf("expected DB_PASSWORD secret value, got %q", bundle.Secrets["DB_PASSWORD"].Expose())
	}
	if bundle.FlatEnv["DB_PASSWORD"].Expose() != "super-secret-uat-pw" {
		t.Fatalf("expected FlatEnv DB_PASSWORD secret value, got %q", bundle.FlatEnv["DB_PASSWORD"].Expose())
	}
	if _, hasDynamic := bundle.Secrets["DYNAMIC_RO_DB"]; hasDynamic {
		t.Fatal("expected DATABASE_DYNAMIC ref not to be resolved into static KV bundle secrets")
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("bundle assembled", slog.Any("bundle", bundle))
	if strings.Contains(logBuf.String(), "super-secret-uat-pw") {
		t.Fatal("RuntimeBundle leaked raw secret value into structured logs")
	}

	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal RuntimeBundle: %v", err)
	}
	if strings.Contains(string(rawJSON), "super-secret-uat-pw") {
		t.Fatal("RuntimeBundle leaked raw secret value on direct JSON marshal")
	}

	if len(auditRec.entries) != 1 {
		t.Fatalf("expected 1 consolidated audit entry, got %d", len(auditRec.entries))
	}
	entry := auditRec.entries[0]
	if entry.Action != "runtime.bundle_resolved" {
		t.Fatalf("expected audit action runtime.bundle_resolved, got %q", entry.Action)
	}
	metaBytes, _ := json.Marshal(entry.Metadata)
	if strings.Contains(string(metaBytes), "super-secret-uat-pw") {
		t.Fatal("audit metadata leaked secret value")
	}
}

func TestAssembleBundleEnforcesRBACSecretGating(t *testing.T) {
	repo, authz, prov, auditRec, actor := newTestFixture()
	authz.allowedVerbs[access.VerbSecretRefResolve] = false
	svc := NewService(repo, authz, prov, auditRec)

	bundleNoSecrets, notModified, err := svc.AssembleBundle(context.Background(), actor, BundleQuery{
		Project:        "core-banking",
		Service:        "payment-service",
		Environment:    "uat",
		ResolveSecrets: false,
	})
	if err != nil || notModified || len(bundleNoSecrets.Secrets) != 0 {
		t.Fatalf("expected bundle without secrets when resolve_secrets=false, err=%v", err)
	}

	_, _, err = svc.AssembleBundle(context.Background(), actor, BundleQuery{
		Project:        "core-banking",
		Service:        "payment-service",
		Environment:    "uat",
		ResolveSecrets: true,
	})
	appErr, ok := apperror.From(err)
	if !ok || appErr.Code != apperror.CodeForbidden {
		t.Fatalf("expected Forbidden when caller lacks secretref.resolve, got %v", err)
	}
	if prov.resolveHit != 0 {
		t.Fatalf("expected provider not to be called when RBAC denies secret resolution, got %d", prov.resolveHit)
	}

	authz.allowedVerbs[access.VerbConfigRead] = false
	_, _, err = svc.AssembleBundle(context.Background(), actor, BundleQuery{
		Project:     "core-banking",
		Service:     "payment-service",
		Environment: "uat",
	})
	appErr, ok = apperror.From(err)
	if !ok || appErr.Code != apperror.CodeForbidden {
		t.Fatalf("expected Forbidden when caller lacks config.read, got %v", err)
	}
}

func TestHandlerGetRuntimeBundleHTTPResponses(t *testing.T) {
	repo, authz, prov, auditRec, actor := newTestFixture()
	svc := NewService(repo, authz, prov, auditRec)
	handler := NewHandler(svc)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/runtime/bundle?project=core-banking&service=payment-service&env=uat", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when actor missing, got %d", unauthRec.Code)
	}

	invalidReq := httptest.NewRequest(http.MethodGet, "/api/v1/runtime/bundle?project=core-banking", nil)
	invalidReq = invalidReq.WithContext(access.WithActor(invalidReq.Context(), actor))
	invalidRec := httptest.NewRecorder()
	mux.ServeHTTP(invalidRec, invalidReq)
	if invalidRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on missing query params, got %d", invalidRec.Code)
	}

	okReq := httptest.NewRequest(http.MethodGet, "/api/v1/runtime/bundle?project=core-banking&service=payment-service&env=uat&resolve_secrets=true", nil)
	okReq = okReq.WithContext(access.WithActor(okReq.Context(), actor))
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", okRec.Code, okRec.Body.String())
	}
	if got := okRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("expected Cache-Control private, no-store, got %q", got)
	}
	etagHeader := okRec.Header().Get("ETag")
	if etagHeader == "" {
		t.Fatal("expected ETag header on 200 OK")
	}

	var envelope struct {
		Data RuntimeBundleResponse `json:"data"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode bundle response: %v", err)
	}
	if envelope.Data.Secrets["DB_PASSWORD"] != "super-secret-uat-pw" {
		t.Fatalf("expected exposed secret in authenticated HTTP response, got %q", envelope.Data.Secrets["DB_PASSWORD"])
	}
	if envelope.Data.FlatEnv["PAYMENTS_DB_HOST"] != "postgres" {
		t.Fatalf("expected PAYMENTS_DB_HOST in flat_env, got %q", envelope.Data.FlatEnv["PAYMENTS_DB_HOST"])
	}

	notModReq := httptest.NewRequest(http.MethodGet, "/api/v1/runtime/bundle?project=core-banking&service=payment-service&env=uat&resolve_secrets=true", nil)
	notModReq.Header.Set("If-None-Match", etagHeader)
	notModReq = notModReq.WithContext(access.WithActor(notModReq.Context(), actor))
	notModRec := httptest.NewRecorder()
	mux.ServeHTTP(notModRec, notModReq)
	if notModRec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", notModRec.Code)
	}
	if notModRec.Body.Len() != 0 {
		t.Fatalf("expected empty body on 304 Not Modified, got %q", notModRec.Body.String())
	}
	if notModRec.Header().Get("ETag") != etagHeader {
		t.Fatalf("expected matching ETag header on 304, got %q vs %q", notModRec.Header().Get("ETag"), etagHeader)
	}
	if got := notModRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("expected Cache-Control private, no-store on 304, got %q", got)
	}
}
