package access

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/google/uuid"
)

type memoryDynamicLeaseStore struct {
	refs   map[uuid.UUID][]DynamicSecretRefInfo
	leases map[uuid.UUID]*SecretLeaseRecord
}

func newMemoryDynamicLeaseStore() *memoryDynamicLeaseStore {
	return &memoryDynamicLeaseStore{
		refs:   make(map[uuid.UUID][]DynamicSecretRefInfo),
		leases: make(map[uuid.UUID]*SecretLeaseRecord),
	}
}

func (m *memoryDynamicLeaseStore) FindDynamicSecretRefsForResource(_ context.Context, _, _, _, resourceID uuid.UUID) ([]DynamicSecretRefInfo, error) {
	return m.refs[resourceID], nil
}

func (m *memoryDynamicLeaseStore) CreateSecretLease(_ context.Context, lease *SecretLeaseRecord) error {
	cp := *lease
	m.leases[lease.ID] = &cp
	return nil
}

func (m *memoryDynamicLeaseStore) ListActiveLeasesByAccessRequest(_ context.Context, orgID, accessRequestID uuid.UUID) ([]*SecretLeaseRecord, error) {
	var out []*SecretLeaseRecord
	for _, l := range m.leases {
		if l.OrganizationID == orgID && l.AccessRequestID != nil && *l.AccessRequestID == accessRequestID && l.Status == "ACTIVE" {
			cp := *l
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memoryDynamicLeaseStore) ListLeasesNeedingRevocation(_ context.Context, now time.Time, _ int) ([]*SecretLeaseRecord, error) {
	var out []*SecretLeaseRecord
	for _, l := range m.leases {
		if l.Status == "REVOCATION_FAILED" || (l.Status == "ACTIVE" && !l.ExpiresAt.After(now)) {
			cp := *l
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memoryDynamicLeaseStore) MarkSecretLeaseRevoked(_ context.Context, leaseID uuid.UUID, finalStatus string, revokedAt time.Time) error {
	l, ok := m.leases[leaseID]
	if !ok {
		return apperror.NotFound("secret lease")
	}
	l.Status = finalStatus
	ts := revokedAt
	l.RevokedAt = &ts
	l.LastError = ""
	return nil
}

func (m *memoryDynamicLeaseStore) MarkSecretLeaseRevocationFailed(_ context.Context, leaseID uuid.UUID, errMsg string) error {
	l, ok := m.leases[leaseID]
	if !ok {
		return apperror.NotFound("secret lease")
	}
	l.Status = "REVOCATION_FAILED"
	l.RevocationAttempts++
	l.LastError = errMsg
	return nil
}

func TestSelectDynamicSecretRefRolePreference(t *testing.T) {
	if _, err := selectDynamicSecretRef(nil, RoleViewer); !apperror.HasCode(err, apperror.CodeNotFound) {
		t.Fatalf("expected NOT_FOUND for empty refs, got %v", err)
	}

	roRef := DynamicSecretRefInfo{ID: uuid.Must(uuid.NewV7()), DynamicRoleName: "payments-db-readonly", SecretURI: "openbao://database/creds/payments-db-readonly"}
	rwRef := DynamicSecretRefInfo{ID: uuid.Must(uuid.NewV7()), DynamicRoleName: "payments-db-readwrite", SecretURI: "openbao://database/creds/payments-db-readwrite"}
	refs := []DynamicSecretRefInfo{rwRef, roRef}

	gotViewer, err := selectDynamicSecretRef(refs, RoleViewer)
	if err != nil || gotViewer.ID != roRef.ID {
		t.Fatalf("expected readonly ref for VIEWER, got %+v err=%v", gotViewer, err)
	}

	gotDev, err := selectDynamicSecretRef(refs, RoleDeveloper)
	if err != nil || gotDev.ID != rwRef.ID {
		t.Fatalf("expected readwrite ref for DEVELOPER, got %+v err=%v", gotDev, err)
	}

	gotLead, err := selectDynamicSecretRef(refs, RoleServiceLead)
	if err != nil || gotLead.ID != rwRef.ID {
		t.Fatalf("expected readwrite ref for SERVICE_LEAD, got %+v err=%v", gotLead, err)
	}
}

func TestIssueDynamicCredentialsGuardsAndHTTP(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	envID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())
	requesterID := uuid.Must(uuid.NewV7())
	approverID := uuid.Must(uuid.NewV7())
	otherID := uuid.Must(uuid.NewV7())

	baoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/database/creds/payments-db-readonly" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease_id":       "database/creds/payments-db-readonly/lease-1",
				"lease_duration": 1800,
				"data": map[string]any{
					"username": "v-token-ro-1234",
					"password": "ephemeral-secret-pass",
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer baoSrv.Close()

	baoProv, err := secretprovider.NewOpenBaoProvider(baoSrv.URL, "dev-tok", 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}
	registry := secretprovider.NewRegistry(secretprovider.ProviderTypeOpenBao, baoProv, secretprovider.NewMockProvider())

	repo := newMemoryAccessRepo()
	reqRepo := newMemoryAccessReqRepo()
	leaseStore := newMemoryDynamicLeaseStore()
	leaseStore.refs[resID] = []DynamicSecretRefInfo{
		{
			ID:                 uuid.Must(uuid.NewV7()),
			ProviderType:       secretprovider.ProviderTypeOpenBao,
			SecretURI:          "openbao://database/creds/payments-db-readonly",
			DynamicRoleName:    "payments-db-readonly",
			MaxLeaseTTLSeconds: 3600,
			ResourceHost:       "postgres",
			ResourcePort:       5432,
			ResourceDatabase:   "iconfigly",
		},
	}

	svc := NewServiceWithTemporaryAccess(repo, reqRepo, NewAuthorizer(repo), nil, nil, database.NewTxManager(nil)).
		WithDynamicLeases(registry, leaseStore)

	now := time.Now().UTC().Truncate(time.Microsecond)
	exp := now.Add(45 * time.Minute)
	activeReq := &AccessRequest{
		ID:              uuid.Must(uuid.NewV7()),
		OrganizationID:  orgID,
		ProjectID:       projectID,
		EnvironmentID:   envID,
		RequesterUserID: requesterID,
		ScopeType:       ScopeResource,
		ScopeID:         resID,
		RequestedRole:   RoleViewer,
		DurationMinutes: 45,
		Reason:          "Investigate read replica latency",
		Status:          AccessRequestActive,
		ReviewedBy:      &approverID,
		ExpiresAt:       &exp,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	_ = reqRepo.CreateRequest(context.Background(), activeReq)

	pendingReq := *activeReq
	pendingReq.ID = uuid.Must(uuid.NewV7())
	pendingReq.Status = AccessRequestPending
	pendingReq.ExpiresAt = nil
	_ = reqRepo.CreateRequest(context.Background(), &pendingReq)

	svcScopeReq := *activeReq
	svcScopeReq.ID = uuid.Must(uuid.NewV7())
	svcScopeReq.ScopeType = ScopeService
	_ = reqRepo.CreateRequest(context.Background(), &svcScopeReq)

	ctx := context.Background()
	requester := Actor{UserID: requesterID, OrganizationID: orgID}
	other := Actor{UserID: otherID, OrganizationID: orgID, IsSuperAdmin: true}

	if _, err := svc.IssueDynamicCredentialsForAccess(ctx, other, projectID, activeReq.ID); !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected 403 for non-owner even if super admin, got %v", err)
	}
	if _, err := svc.IssueDynamicCredentialsForAccess(ctx, requester, projectID, pendingReq.ID); !apperror.HasCode(err, apperror.CodeConflict) {
		t.Fatalf("expected 409 for PENDING request, got %v", err)
	}
	if _, err := svc.IssueDynamicCredentialsForAccess(ctx, requester, projectID, svcScopeReq.ID); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected 422 for non-RESOURCE scope, got %v", err)
	}

	handler := NewHandler(svc)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	httpReq := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/access-requests/"+activeReq.ID.String()+"/credentials", nil)
	httpReq = httpReq.WithContext(WithActor(httpReq.Context(), requester))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var env httputil.Envelope[EphemeralCredentialsDTO]
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode credentials response: %v", err)
	}
	if env.Data.Username != "v-token-ro-1234" || env.Data.Password != "ephemeral-secret-pass" || !strings.Contains(env.Data.ConnectionCommand, "psql") {
		t.Fatalf("unexpected ephemeral credentials DTO: %+v", env.Data)
	}
	if len(leaseStore.leases) != 1 {
		t.Fatalf("expected 1 persisted SecretLeaseRecord, got %d", len(leaseStore.leases))
	}
}

func TestTwoPhaseRevocationAndRetryResilience(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	envID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())
	requesterID := uuid.Must(uuid.NewV7())
	adminID := uuid.Must(uuid.NewV7())

	revokeShouldFail := true
	revokeCalls := 0
	baoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/v1/sys/leases/revoke" {
			revokeCalls++
			if revokeShouldFail {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer baoSrv.Close()

	baoProv, err := secretprovider.NewOpenBaoProvider(baoSrv.URL, "dev-tok", 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}
	registry := secretprovider.NewRegistry(secretprovider.ProviderTypeOpenBao, baoProv, secretprovider.NewMockProvider())

	repo := newMemoryAccessRepo()
	reqRepo := newMemoryAccessReqRepo()
	leaseStore := newMemoryDynamicLeaseStore()
	txManager := database.NewTxManager(nil)
	svc := NewServiceWithTemporaryAccess(repo, reqRepo, NewAuthorizer(repo), nil, nil, txManager).
		WithDynamicLeases(registry, leaseStore)

	now := time.Now().UTC().Truncate(time.Microsecond)
	exp := now.Add(30 * time.Minute)
	binding := &RoleBinding{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		SubjectType:    SubjectUser,
		SubjectID:      requesterID,
		RoleName:       RoleViewer,
		ScopeType:      ScopeResource,
		ScopeID:        resID,
		ExpiresAt:      &exp,
		CreatedAt:      now,
	}
	_ = repo.Create(context.Background(), binding)

	req := &AccessRequest{
		ID:              uuid.Must(uuid.NewV7()),
		OrganizationID:  orgID,
		ProjectID:       projectID,
		EnvironmentID:   envID,
		RequesterUserID: requesterID,
		ScopeType:       ScopeResource,
		ScopeID:         resID,
		RequestedRole:   RoleViewer,
		DurationMinutes: 30,
		Reason:          "Emergency diagnostic query",
		Status:          AccessRequestActive,
		RoleBindingID:   &binding.ID,
		ExpiresAt:       &exp,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	_ = reqRepo.CreateRequest(context.Background(), req)

	leaseRec := &SecretLeaseRecord{
		ID:                uuid.Must(uuid.NewV7()),
		OrganizationID:    orgID,
		ProjectID:         projectID,
		EnvironmentID:     envID,
		AccessRequestID:   &req.ID,
		SecretRefID:       uuid.Must(uuid.NewV7()),
		UserID:            requesterID,
		ProviderType:      secretprovider.ProviderTypeOpenBao,
		OpenBaoLeaseID:    "database/creds/payments-db-readonly/retry-lease-1",
		EphemeralUsername: "v-token-retry",
		LeaseTTLSeconds:   1800,
		Status:            "ACTIVE",
		IssuedAt:          now,
		ExpiresAt:         exp,
	}
	_ = leaseStore.CreateSecretLease(context.Background(), leaseRec)

	admin := Actor{UserID: adminID, OrganizationID: orgID, IsSuperAdmin: true}
	ctx := context.Background()

	// Phase 1: OpenBao unreachable -> control-plane binding still deleted & lease marked REVOCATION_FAILED.
	revokedReq, err := svc.RevokeTemporaryAccess(ctx, admin, projectID, req.ID, "incident resolved")
	if err != nil {
		t.Fatalf("RevokeTemporaryAccess: %v", err)
	}
	if revokedReq.Status != AccessRequestRevoked {
		t.Fatalf("expected REVOKED status, got %s", revokedReq.Status)
	}
	if _, err := repo.GetByID(ctx, orgID, binding.ID); !apperror.HasCode(err, apperror.CodeNotFound) {
		t.Fatalf("expected role_binding deleted immediately, got %v", err)
	}
	storedLease := leaseStore.leases[leaseRec.ID]
	if storedLease.Status != "REVOCATION_FAILED" || storedLease.RevocationAttempts != 1 || storedLease.LastError == "" {
		t.Fatalf("expected REVOCATION_FAILED with attempt 1, got %+v", storedLease)
	}

	// Phase 2: OpenBao recovers -> RetryFailedLeaseRevocations succeeds and marks REVOKED.
	revokeShouldFail = false
	retried, err := svc.RetryFailedLeaseRevocations(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("RetryFailedLeaseRevocations: %v", err)
	}
	if retried != 1 || revokeCalls != 2 {
		t.Fatalf("expected 1 retried lease and 2 revoke calls, got retried=%d calls=%d", retried, revokeCalls)
	}
	if storedLease.Status != "REVOKED" || storedLease.RevokedAt == nil || storedLease.LastError != "" {
		t.Fatalf("expected lease REVOKED after retry, got %+v", storedLease)
	}
	_ = audit.TargetTypeResource
}
