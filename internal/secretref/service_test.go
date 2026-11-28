package secretref

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/valueobject"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type memorySecretRefRepo struct {
	refs map[uuid.UUID]*SecretRef
}

func newMemorySecretRefRepo() *memorySecretRefRepo {
	return &memorySecretRefRepo{refs: make(map[uuid.UUID]*SecretRef)}
}

func (m *memorySecretRefRepo) Create(_ context.Context, ref *SecretRef) error {
	for _, ex := range m.refs {
		sameRes := (ex.ResourceID == nil && ref.ResourceID == nil) || (ex.ResourceID != nil && ref.ResourceID != nil && *ex.ResourceID == *ref.ResourceID)
		sameSvc := (ex.ServiceID == nil && ref.ServiceID == nil) || (ex.ServiceID != nil && ref.ServiceID != nil && *ex.ServiceID == *ref.ServiceID)
		if ex.EnvironmentID == ref.EnvironmentID && sameRes && sameSvc && ex.RefKey == ref.RefKey {
			return apperror.Conflict("secret reference with this key already exists for target in environment")
		}
	}
	cp := *ref
	m.refs[ref.ID] = &cp
	return nil
}

func (m *memorySecretRefRepo) GetByID(_ context.Context, orgID, projectID, secretRefID uuid.UUID) (*SecretRef, error) {
	ref, ok := m.refs[secretRefID]
	if !ok || ref.OrganizationID != orgID || ref.ProjectID != projectID {
		return nil, apperror.NotFound("secret reference")
	}
	cp := *ref
	return &cp, nil
}

func (m *memorySecretRefRepo) List(_ context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*SecretRef, error) {
	var out []*SecretRef
	for _, ref := range m.refs {
		if ref.OrganizationID != orgID || ref.ProjectID != projectID {
			continue
		}
		if filter.EnvironmentID != nil && ref.EnvironmentID != *filter.EnvironmentID {
			continue
		}
		if filter.ResourceID != nil && (ref.ResourceID == nil || *ref.ResourceID != *filter.ResourceID) {
			continue
		}
		if filter.ServiceID != nil && (ref.ServiceID == nil || *ref.ServiceID != *filter.ServiceID) {
			continue
		}
		cp := *ref
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memorySecretRefRepo) UpdateRotation(_ context.Context, orgID, secretRefID uuid.UUID, newVersion int, rotatedAt time.Time) (*SecretRef, error) {
	ref, ok := m.refs[secretRefID]
	if !ok || ref.OrganizationID != orgID {
		return nil, apperror.NotFound("secret reference")
	}
	ref.VersionHint = newVersion
	ref.LastRotatedAt = rotatedAt
	ref.UpdatedAt = rotatedAt
	cp := *ref
	return &cp, nil
}

type memoryEnvRepo struct {
	envs map[uuid.UUID]*environment.Environment
}

func (m *memoryEnvRepo) GetByID(_ context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error) {
	e, ok := m.envs[envID]
	if !ok || e.OrganizationID != orgID || e.ProjectID != projectID {
		return nil, apperror.NotFound("environment")
	}
	return e, nil
}

type memoryResRepo struct {
	resources map[uuid.UUID]*resource.Resource
}

func (m *memoryResRepo) GetByID(_ context.Context, orgID, projectID, resourceID uuid.UUID) (*resource.Resource, error) {
	r, ok := m.resources[resourceID]
	if !ok || r.OrganizationID != orgID || r.ProjectID != projectID {
		return nil, apperror.NotFound("resource")
	}
	return r, nil
}

func (m *memoryResRepo) IncrementVersion(_ context.Context, orgID, projectID, resourceID uuid.UUID) error {
	r, ok := m.resources[resourceID]
	if !ok || r.OrganizationID != orgID || r.ProjectID != projectID {
		return apperror.NotFound("resource")
	}
	r.Version++
	return nil
}

type memorySvcRepo struct {
	services map[uuid.UUID]*service.Service
}

func (m *memorySvcRepo) GetByID(_ context.Context, orgID, projectID, serviceID uuid.UUID) (*service.Service, error) {
	s, ok := m.services[serviceID]
	if !ok || s.OrganizationID != orgID || s.ProjectID != projectID {
		return nil, apperror.NotFound("service")
	}
	return s, nil
}

type memoryAccessRepo struct {
	bindings []*access.RoleBinding
}

func (m *memoryAccessRepo) Create(_ context.Context, _ *access.RoleBinding) error { return nil }
func (m *memoryAccessRepo) GetByID(_ context.Context, _, _ uuid.UUID) (*access.RoleBinding, error) {
	return nil, nil
}
func (m *memoryAccessRepo) Delete(_ context.Context, _, _ uuid.UUID) error { return nil }
func (m *memoryAccessRepo) ListByProject(_ context.Context, _, _ uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}
func (m *memoryAccessRepo) ListByScope(_ context.Context, _ uuid.UUID, _ access.ScopeType, _ uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}
func (m *memoryAccessRepo) FindActiveBindingsForActor(
	_ context.Context,
	orgID, userID uuid.UUID,
	_ []uuid.UUID,
	scopes []access.ScopeRef,
	now time.Time,
) ([]*access.RoleBinding, error) {
	scopeMap := make(map[string]bool)
	for _, sc := range scopes {
		scopeMap[string(sc.Type)+":"+sc.ID.String()] = true
	}
	var out []*access.RoleBinding
	for _, b := range m.bindings {
		if b.OrganizationID != orgID || b.IsExpired(now) {
			continue
		}
		if b.SubjectType == access.SubjectUser && b.SubjectID == userID && scopeMap[string(b.ScopeType)+":"+b.ScopeID.String()] {
			out = append(out, b)
		}
	}
	return out, nil
}
func (m *memoryAccessRepo) FindActiveBindingsForScopes(_ context.Context, _ uuid.UUID, _ []access.ScopeRef, _ time.Time) ([]*access.RoleBinding, error) {
	return nil, nil
}

type memoryAuditRepo struct {
	entries []*audit.AuditEntry
}

func (m *memoryAuditRepo) AppendWithLock(_ context.Context, entry *audit.AuditEntry) error {
	cp := *entry
	cp.ID = uuid.Must(uuid.NewV7())
	cp.CreatedAt = time.Now().UTC()
	m.entries = append(m.entries, &cp)
	return nil
}
func (m *memoryAuditRepo) GetLatestHash(_ context.Context, _ uuid.UUID) (string, error) {
	return audit.GenesisHash, nil
}
func (m *memoryAuditRepo) ListPaginated(_ context.Context, _ audit.QueryFilter) ([]*audit.AuditEntry, error) {
	return m.entries, nil
}
func (m *memoryAuditRepo) ListAllByOrg(_ context.Context, _ uuid.UUID) ([]*audit.AuditEntry, error) {
	return m.entries, nil
}

type secretRefTestHarness struct {
	orgID       uuid.UUID
	projectID   uuid.UUID
	devEnvID    uuid.UUID
	uatEnvID    uuid.UUID
	resourceID  uuid.UUID
	serviceID   uuid.UUID
	adminActor  access.Actor
	viewerActor access.Actor
	leadActor   access.Actor
	accessRepo  *memoryAccessRepo
	resRepo     *memoryResRepo
	auditRepo   *memoryAuditRepo
	svc         *Service
	handler     *Handler
}

func newSecretRefTestHarness(t *testing.T) *secretRefTestHarness {
	t.Helper()

	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())

	devSlug, _ := valueobject.NewSlug("dev")
	devEnv, _ := environment.NewEnvironment(orgID, projectID, devSlug, "Development", 1, false, 0)
	uatSlug, _ := valueobject.NewSlug("uat")
	uatEnv, _ := environment.NewEnvironment(orgID, projectID, uatSlug, "UAT", 3, false, 1)

	resSlug, _ := valueobject.NewSlug("payments-db")
	dbRes, _ := resource.NewResource(orgID, projectID, uatEnv.ID, teamID, resSlug, "Payments DB", resource.TypePostgres, nil)

	svcSlug, _ := valueobject.NewSlug("payment-service")
	paySvc, _ := service.NewServiceEntity(orgID, projectID, teamID, svcSlug, "Payment Service", "", "", "")

	viewerID := uuid.Must(uuid.NewV7())
	leadID := uuid.Must(uuid.NewV7())

	accessRepo := &memoryAccessRepo{
		bindings: []*access.RoleBinding{
			{
				OrganizationID: orgID,
				SubjectType:    access.SubjectUser,
				SubjectID:      viewerID,
				RoleName:       access.RoleViewer,
				ScopeType:      access.ScopeProject,
				ScopeID:        projectID,
			},
			{
				OrganizationID: orgID,
				SubjectType:    access.SubjectUser,
				SubjectID:      leadID,
				RoleName:       access.RoleServiceLead,
				ScopeType:      access.ScopeResource,
				ScopeID:        dbRes.ID,
			},
		},
	}

	resRepo := &memoryResRepo{resources: map[uuid.UUID]*resource.Resource{dbRes.ID: dbRes}}
	svcRepo := &memorySvcRepo{services: map[uuid.UUID]*service.Service{paySvc.ID: paySvc}}
	envRepo := &memoryEnvRepo{envs: map[uuid.UUID]*environment.Environment{
		devEnv.ID: devEnv,
		uatEnv.ID: uatEnv,
	}}
	auditRepo := &memoryAuditRepo{}
	txManager := database.NewTxManager(nil)
	auditSvc := audit.NewService(auditRepo, txManager)
	authorizer := access.NewAuthorizer(accessRepo)
	provider := secretprovider.NewMockProvider()
	repo := newMemorySecretRefRepo()

	svc := NewService(repo, envRepo, resRepo, svcRepo, provider, authorizer, auditSvc, txManager)

	return &secretRefTestHarness{
		orgID:       orgID,
		projectID:   projectID,
		devEnvID:    devEnv.ID,
		uatEnvID:    uatEnv.ID,
		resourceID:  dbRes.ID,
		serviceID:   paySvc.ID,
		adminActor:  access.Actor{UserID: uuid.Must(uuid.NewV7()), OrganizationID: orgID, IsSuperAdmin: true},
		viewerActor: access.Actor{UserID: viewerID, OrganizationID: orgID},
		leadActor:   access.Actor{UserID: leadID, OrganizationID: orgID},
		accessRepo:  accessRepo,
		resRepo:     resRepo,
		auditRepo:   auditRepo,
		svc:         svc,
		handler:     NewHandler(svc),
	}
}

func TestSecretRefDomainValidation(t *testing.T) {
	if _, err := NewSecretURI("https://vault.local/secret#pass"); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for non-openbao scheme, got %v", err)
	}
	if _, err := NewSecretURI("openbao://secret/uat/db?raw=1#pass"); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for query string, got %v", err)
	}

	uri, err := NewSecretURI("openbao://secret/uat/payments-db#password")
	if err != nil {
		t.Fatalf("expected valid URI, got %v", err)
	}

	orgID, projID, envID := uuid.New(), uuid.New(), uuid.New()
	if _, err := NewSecretRef(orgID, projID, envID, nil, nil, "DB_PASSWORD", ProviderMock, uri, nil, nil); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error when both resourceID and serviceID are nil, got %v", err)
	}

	badDays := 0
	svcID := uuid.New()
	if _, err := NewSecretRef(orgID, projID, envID, nil, &svcID, "API_KEY", ProviderMock, uri, &badDays, nil); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for non-positive rotation_interval_days, got %v", err)
	}
}

func TestSecretRefResolveRBACAndAuditWithoutSecretLeakage(t *testing.T) {
	ctx := context.Background()
	h := newSecretRefTestHarness(t)

	// Create secret ref attached to payments-db in UAT.
	created, err := h.svc.CreateSecretRef(ctx, h.adminActor, h.projectID, CreateSecretRefCmd{
		EnvironmentID: h.uatEnvID,
		ResourceID:    &h.resourceID,
		RefKey:        "db_password",
		ProviderType:  ProviderMock,
		SecretURI:     "openbao://secret/uat/payments-db#password",
	})
	if err != nil {
		t.Fatalf("create secret ref: %v", err)
	}
	if created.RefKey != "DB_PASSWORD" || created.VersionHint != 1 {
		t.Fatalf("unexpected created secret ref: %+v", created)
	}

	// VIEWER can list secret ref metadata, but cannot resolve secret value.
	list, err := h.svc.ListSecretRefs(ctx, h.viewerActor, h.projectID, ListFilter{EnvironmentID: &h.uatEnvID})
	if err != nil || len(list) != 1 {
		t.Fatalf("expected viewer to list metadata, got len=%d err=%v", len(list), err)
	}

	_, err = h.svc.ResolveSecretRef(ctx, h.viewerActor, h.projectID, created.ID)
	if !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected FORBIDDEN for VIEWER resolving secret, got %v", err)
	}

	// SERVICE_LEAD on payments-db can resolve the secret value and logs secret_ref.resolved.
	resolved, err := h.svc.ResolveSecretRef(ctx, h.leadActor, h.projectID, created.ID)
	if err != nil {
		t.Fatalf("expected SERVICE_LEAD to resolve secret, got %v", err)
	}
	if resolved.Value == "" || resolved.Version != 1 {
		t.Fatalf("unexpected resolved DTO: %+v", resolved)
	}

	// Verify audit entry exists and NEVER contains the resolved secret value.
	if len(h.auditRepo.entries) != 2 {
		t.Fatalf("expected 2 audit entries (created + resolved), got %d", len(h.auditRepo.entries))
	}
	resolvedAudit := h.auditRepo.entries[1]
	if resolvedAudit.Action != "secret_ref.resolved" {
		t.Fatalf("expected action secret_ref.resolved, got %s", resolvedAudit.Action)
	}
	metaJSON, _ := json.Marshal(resolvedAudit.Metadata)
	if strings.Contains(string(metaJSON), resolved.Value) {
		t.Fatalf("audit metadata leaked resolved secret value: %s", string(metaJSON))
	}

	// Temporary active lease grants secretref.resolve; expired lease denies it.
	tempUserID := uuid.Must(uuid.NewV7())
	tempActor := access.Actor{UserID: tempUserID, OrganizationID: h.orgID}
	future := time.Now().UTC().Add(15 * time.Minute)
	past := time.Now().UTC().Add(-1 * time.Minute)

	h.accessRepo.bindings = append(h.accessRepo.bindings, &access.RoleBinding{
		OrganizationID: h.orgID,
		SubjectType:    access.SubjectUser,
		SubjectID:      tempUserID,
		RoleName:       access.RoleServiceLead,
		ScopeType:      access.ScopeResource,
		ScopeID:        h.resourceID,
		ExpiresAt:      &future,
	})
	if _, err := h.svc.ResolveSecretRef(ctx, tempActor, h.projectID, created.ID); err != nil {
		t.Fatalf("expected active temporary lease to allow resolution, got %v", err)
	}

	h.accessRepo.bindings[len(h.accessRepo.bindings)-1].ExpiresAt = &past
	if _, err := h.svc.ResolveSecretRef(ctx, tempActor, h.projectID, created.ID); !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected expired temporary lease to deny resolution, got %v", err)
	}
}

func TestSecretRefExecuteRotationUpdatesVersionsAndAudits(t *testing.T) {
	ctx := context.Background()
	h := newSecretRefTestHarness(t)

	created, err := h.svc.CreateSecretRef(ctx, h.adminActor, h.projectID, CreateSecretRefCmd{
		EnvironmentID: h.uatEnvID,
		ResourceID:    &h.resourceID,
		RefKey:        "DB_PASSWORD",
		SecretURI:     "openbao://secret/uat/payments-db#password",
	})
	if err != nil {
		t.Fatalf("create secret ref: %v", err)
	}

	// Direct rotation in UAT (required_approvals == 1) without ChangeRequest is denied.
	if _, err := h.svc.ExecuteRotation(ctx, h.adminActor, h.projectID, created.ID, nil); !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected FORBIDDEN rotating in governed env without ChangeRequest, got %v", err)
	}

	changeReqID := uuid.Must(uuid.NewV7())
	rotated, err := h.svc.ExecuteRotation(ctx, h.adminActor, h.projectID, created.ID, &changeReqID)
	if err != nil {
		t.Fatalf("execute rotation with changeReqID: %v", err)
	}
	if rotated.VersionHint != 2 {
		t.Fatalf("expected version_hint 2, got %d", rotated.VersionHint)
	}
	if h.resRepo.resources[h.resourceID].Version != 2 {
		t.Fatalf("expected attached resource version incremented to 2, got %d", h.resRepo.resources[h.resourceID].Version)
	}
}

func TestSecretRefHandlerRoutesAndRFC9457Errors(t *testing.T) {
	h := newSecretRefTestHarness(t)
	mux := http.NewServeMux()
	h.handler.RegisterRoutes(mux)

	// 1. Unauthenticated -> 401 RFC 9457.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/secret-refs", nil)
	recNoAuth := httptest.NewRecorder()
	mux.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized || recNoAuth.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("expected 401 problem+json, got %d", recNoAuth.Code)
	}

	// 2. POST create secret ref -> 201.
	body, _ := json.Marshal(CreateSecretRefCmd{
		EnvironmentID: h.uatEnvID,
		ResourceID:    &h.resourceID,
		RefKey:        "DB_PASSWORD",
		SecretURI:     "openbao://secret/uat/payments-db#password",
	})
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/secret-refs", bytes.NewReader(body))
	reqCreate = reqCreate.WithContext(access.WithActor(reqCreate.Context(), h.adminActor))
	recCreate := httptest.NewRecorder()
	mux.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", recCreate.Code, recCreate.Body.String())
	}

	var createdEnv httputil.Envelope[*SecretRef]
	if err := json.Unmarshal(recCreate.Body.Bytes(), &createdEnv); err != nil {
		t.Fatalf("unmarshal created ref: %v", err)
	}

	// 3. GET list secret refs -> 200.
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/secret-refs?env_id="+h.uatEnvID.String(), nil)
	reqList = reqList.WithContext(access.WithActor(reqList.Context(), h.viewerActor))
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recList.Code, recList.Body.String())
	}

	// 4. POST resolve as VIEWER -> 403 Forbidden.
	reqResolveDenied := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/secret-refs/"+createdEnv.Data.ID.String()+"/resolve", nil)
	reqResolveDenied = reqResolveDenied.WithContext(access.WithActor(reqResolveDenied.Context(), h.viewerActor))
	recResolveDenied := httptest.NewRecorder()
	mux.ServeHTTP(recResolveDenied, reqResolveDenied)
	if recResolveDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer resolve, got %d", recResolveDenied.Code)
	}

	// 5. POST resolve as SERVICE_LEAD -> 200 OK with ephemeral value.
	reqResolveOK := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/secret-refs/"+createdEnv.Data.ID.String()+"/resolve", nil)
	reqResolveOK = reqResolveOK.WithContext(access.WithActor(reqResolveOK.Context(), h.leadActor))
	recResolveOK := httptest.NewRecorder()
	mux.ServeHTTP(recResolveOK, reqResolveOK)
	if recResolveOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for lead resolve, got %d: %s", recResolveOK.Code, recResolveOK.Body.String())
	}
}

func setupSecretRefIntegrationDB(t *testing.T) (*pgxpool.Pool, *database.TxManager, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	pool, err := database.NewPostgres(dbURL)
	if err != nil {
		t.Fatalf("connect to database: %v", err)
	}
	t.Cleanup(pool.Close)

	ctx := context.Background()
	suffix := uuid.NewString()[:8]

	var orgID, userID, teamID, projectID, devEnvID, resID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ($1, $2) RETURNING id`, "sec-org-"+suffix, "SecretRef Test Org").Scan(&orgID); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO users (organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, $4, true) RETURNING id`, orgID, "sec-"+suffix+"@example.com", "Secret Admin", "hash").Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO teams (organization_id, slug, name) VALUES ($1, $2, $3) RETURNING id`, orgID, "sec-team-"+suffix, "Secret Team").Scan(&teamID); err != nil {
		t.Fatalf("insert team: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO projects (organization_id, slug, name) VALUES ($1, $2, $3) RETURNING id`, orgID, "sec-proj-"+suffix, "Secret Project").Scan(&projectID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO environments (organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, 'dev', 'Development', 1, false, 0) RETURNING id`, orgID, projectID).Scan(&devEnvID); err != nil {
		t.Fatalf("insert env: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO resources (organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, 'payments-db', 'Payments DB', 'POSTGRES') RETURNING id`, orgID, projectID, devEnvID, teamID).Scan(&resID); err != nil {
		t.Fatalf("insert resource: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM resources WHERE id = $1", resID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE id = $1", teamID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	return pool, database.NewTxManager(pool), orgID, userID, projectID, devEnvID, resID, teamID
}

func TestSecretRefPostgresIntegration(t *testing.T) {
	_, txManager, orgID, userID, projectID, devEnvID, resID, _ := setupSecretRefIntegrationDB(t)

	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)
	accessRepo := access.NewPostgresRepository(txManager)
	authorizer := access.NewAuthorizer(accessRepo)
	envRepo := environment.NewPostgresRepository(txManager)
	resRepo := resource.NewPostgresRepository(txManager)
	svcRepo := service.NewPostgresRepository(txManager)
	provider := secretprovider.NewMockProvider()
	repo := NewPostgresRepository(txManager)

	srSvc := NewService(repo, envRepo, resRepo, svcRepo, provider, authorizer, auditSvc, txManager)
	ctx := context.Background()
	admin := access.Actor{UserID: userID, OrganizationID: orgID, IsSuperAdmin: true}

	created, err := srSvc.CreateSecretRef(ctx, admin, projectID, CreateSecretRefCmd{
		EnvironmentID: devEnvID,
		ResourceID:    &resID,
		RefKey:        "DB_PASSWORD",
		SecretURI:     "openbao://secret/dev/payments-db#password",
	})
	if err != nil {
		t.Fatalf("create secret ref: %v", err)
	}

	resolved, err := srSvc.ResolveSecretRef(ctx, admin, projectID, created.ID)
	if err != nil {
		t.Fatalf("resolve secret ref: %v", err)
	}

	rotated, err := srSvc.ExecuteRotation(ctx, admin, projectID, created.ID, nil)
	if err != nil {
		t.Fatalf("rotate secret ref: %v", err)
	}
	if rotated.VersionHint != 2 {
		t.Fatalf("expected version_hint 2, got %d", rotated.VersionHint)
	}

	resAfter, err := resRepo.GetByID(ctx, orgID, projectID, resID)
	if err != nil {
		t.Fatalf("get resource after rotation: %v", err)
	}
	if resAfter.Version != 2 {
		t.Fatalf("expected resource version incremented to 2, got %d", resAfter.Version)
	}

	verifyRes, err := auditSvc.VerifyHashChain(ctx, orgID)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if !verifyRes.Valid || verifyRes.TotalCount != 3 {
		t.Fatalf("expected 3 valid audit entries (created, resolved, rotated), got %+v", verifyRes)
	}

	entries, err := auditRepo.ListAllByOrg(ctx, orgID)
	if err != nil {
		t.Fatalf("list audit entries: %v", err)
	}
	for _, e := range entries {
		raw, _ := json.Marshal(e.Metadata)
		if strings.Contains(string(raw), resolved.Value) {
			t.Fatalf("audit entry %s leaked resolved secret value", e.Action)
		}
	}
}
