package configitem

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/valueobject"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type memoryConfigRepo struct {
	items    map[uuid.UUID]*ConfigItem
	versions map[uuid.UUID][]*ConfigVersion
}

func newMemoryConfigRepo() *memoryConfigRepo {
	return &memoryConfigRepo{
		items:    make(map[uuid.UUID]*ConfigItem),
		versions: make(map[uuid.UUID][]*ConfigVersion),
	}
}

func (m *memoryConfigRepo) ListByServiceAndEnv(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) ([]*ConfigItem, error) {
	var out []*ConfigItem
	for _, it := range m.items {
		if it.OrganizationID == orgID && it.ProjectID == projectID && it.ServiceID == serviceID && it.EnvironmentID == envID && !it.IsDeleted {
			cp := *it
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memoryConfigRepo) GetByID(ctx context.Context, orgID, projectID, configItemID uuid.UUID) (*ConfigItem, error) {
	it, ok := m.items[configItemID]
	if !ok || it.OrganizationID != orgID || it.ProjectID != projectID {
		return nil, apperror.NotFound("config item")
	}
	cp := *it
	return &cp, nil
}

func (m *memoryConfigRepo) GetByKey(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID, key ConfigKey) (*ConfigItem, error) {
	for _, it := range m.items {
		if it.OrganizationID == orgID && it.ProjectID == projectID && it.ServiceID == serviceID && it.EnvironmentID == envID && it.Key == key {
			cp := *it
			return &cp, nil
		}
	}
	return nil, apperror.NotFound("config item")
}

func (m *memoryConfigRepo) UpsertItemAndAppendVersion(ctx context.Context, item *ConfigItem, ver *ConfigVersion) error {
	cp := *item
	m.items[item.ID] = &cp
	vcp := *ver
	m.versions[item.ID] = append([]*ConfigVersion{&vcp}, m.versions[item.ID]...)
	return nil
}

func (m *memoryConfigRepo) ListVersionHistory(ctx context.Context, orgID, configItemID uuid.UUID) ([]*ConfigVersion, error) {
	list := m.versions[configItemID]
	out := make([]*ConfigVersion, 0, len(list))
	for _, v := range list {
		if v.OrganizationID == orgID {
			cp := *v
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memoryConfigRepo) GetVersion(ctx context.Context, orgID, configItemID uuid.UUID, versionNumber int) (*ConfigVersion, error) {
	for _, v := range m.versions[configItemID] {
		if v.OrganizationID == orgID && v.VersionNumber == versionNumber {
			cp := *v
			return &cp, nil
		}
	}
	return nil, apperror.NotFound("config version")
}

type memorySvcRepo struct {
	services map[uuid.UUID]*service.Service
}

func (m *memorySvcRepo) GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*service.Service, error) {
	s, ok := m.services[serviceID]
	if !ok || s.OrganizationID != orgID || s.ProjectID != projectID {
		return nil, apperror.NotFound("service")
	}
	return s, nil
}

type memoryEnvRepo struct {
	envs map[uuid.UUID]*environment.Environment
}

func (m *memoryEnvRepo) GetByID(ctx context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error) {
	e, ok := m.envs[envID]
	if !ok || e.OrganizationID != orgID || e.ProjectID != projectID {
		return nil, apperror.NotFound("environment")
	}
	return e, nil
}

type memoryAccessRepo struct {
	bindings []*access.RoleBinding
}

func (m *memoryAccessRepo) Create(ctx context.Context, b *access.RoleBinding) error { return nil }
func (m *memoryAccessRepo) GetByID(ctx context.Context, orgID, id uuid.UUID) (*access.RoleBinding, error) {
	return nil, nil
}
func (m *memoryAccessRepo) Delete(ctx context.Context, orgID, id uuid.UUID) error { return nil }
func (m *memoryAccessRepo) ListByProject(ctx context.Context, orgID, projectID uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}
func (m *memoryAccessRepo) ListByScope(ctx context.Context, orgID uuid.UUID, scopeType access.ScopeType, scopeID uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}
func (m *memoryAccessRepo) FindActiveBindingsForActor(
	ctx context.Context,
	orgID, userID uuid.UUID,
	teamIDs []uuid.UUID,
	scopes []access.ScopeRef,
	now time.Time,
) ([]*access.RoleBinding, error) {
	scopeMap := make(map[string]bool)
	for _, sc := range scopes {
		scopeMap[string(sc.Type)+":"+sc.ID.String()] = true
	}
	var out []*access.RoleBinding
	for _, b := range m.bindings {
		if b.OrganizationID == orgID && b.SubjectType == access.SubjectUser && b.SubjectID == userID && scopeMap[string(b.ScopeType)+":"+b.ScopeID.String()] {
			out = append(out, b)
		}
	}
	return out, nil
}
func (m *memoryAccessRepo) FindActiveBindingsForScopes(ctx context.Context, orgID uuid.UUID, scopes []access.ScopeRef, now time.Time) ([]*access.RoleBinding, error) {
	return nil, nil
}

type configTestHarness struct {
	orgID      uuid.UUID
	projectID  uuid.UUID
	devEnvID   uuid.UUID
	prodEnvID  uuid.UUID
	serviceID  uuid.UUID
	adminActor access.Actor
	devActor   access.Actor
	accessRepo *memoryAccessRepo
	configRepo *memoryConfigRepo
	svc        *Service
	handler    *Handler
}

func newConfigTestHarness(t *testing.T) *configTestHarness {
	t.Helper()

	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())

	devSlug, _ := valueobject.NewSlug("dev")
	devEnv, _ := environment.NewEnvironment(orgID, projectID, devSlug, "Development", 1, false, 0)
	prodSlug, _ := valueobject.NewSlug("prod")
	prodEnv, _ := environment.NewEnvironment(orgID, projectID, prodSlug, "Production", 4, true, 2)

	svcSlug, _ := valueobject.NewSlug("payment-service")
	paySvc, _ := service.NewServiceEntity(orgID, projectID, teamID, svcSlug, "Payment Service", "", "", "")

	configRepo := newMemoryConfigRepo()
	svcRepo := &memorySvcRepo{services: map[uuid.UUID]*service.Service{paySvc.ID: paySvc}}
	envRepo := &memoryEnvRepo{envs: map[uuid.UUID]*environment.Environment{
		devEnv.ID:  devEnv,
		prodEnv.ID: prodEnv,
	}}

	devUserID := uuid.Must(uuid.NewV7())
	accessRepo := &memoryAccessRepo{
		bindings: []*access.RoleBinding{
			{
				OrganizationID: orgID,
				SubjectType:    access.SubjectUser,
				SubjectID:      devUserID,
				RoleName:       access.RoleDeveloper,
				ScopeType:      access.ScopeEnvironment,
				ScopeID:        devEnv.ID,
			},
		},
	}

	authorizer := access.NewAuthorizer(accessRepo)
	txManager := database.NewTxManager(nil)
	cfgSvc := NewService(configRepo, svcRepo, envRepo, authorizer, nil, txManager)

	return &configTestHarness{
		orgID:      orgID,
		projectID:  projectID,
		devEnvID:   devEnv.ID,
		prodEnvID:  prodEnv.ID,
		serviceID:  paySvc.ID,
		adminActor: access.Actor{UserID: uuid.Must(uuid.NewV7()), OrganizationID: orgID, IsSuperAdmin: true},
		devActor:   access.Actor{UserID: devUserID, OrganizationID: orgID},
		accessRepo: accessRepo,
		configRepo: configRepo,
		svc:        cfgSvc,
		handler:    NewHandler(cfgSvc),
	}
}

func TestServiceApplyMutationsVersioningDiffAndRollback(t *testing.T) {
	ctx := context.Background()
	h := newConfigTestHarness(t)

	// 1. Apply initial config in DEV (required_approvals == 0).
	items, err := h.svc.ApplyBatchMutations(ctx, h.adminActor, h.projectID, h.serviceID, h.devEnvID, nil, []KeyMutation{
		{Key: "log_level", ValueType: ValueTypeString, Value: "info", Description: "Log verbosity"},
		{Key: "PAYMENT_RETRY_COUNT", ValueType: ValueTypeNumber, Value: "3"},
	}, "initial seed")
	if err != nil {
		t.Fatalf("apply initial mutations: %v", err)
	}
	if len(items) != 2 || items[0].Key != "LOG_LEVEL" || items[0].CurrentVersionNumber != 1 {
		t.Fatalf("unexpected created items: %+v", items)
	}

	retryItemID := items[1].ID

	// 2. Update PAYMENT_RETRY_COUNT -> v2.
	updated, err := h.svc.ApplyBatchMutations(ctx, h.adminActor, h.projectID, h.serviceID, h.devEnvID, nil, []KeyMutation{
		{Key: "PAYMENT_RETRY_COUNT", ValueType: ValueTypeNumber, Value: "10"},
	}, "increase retries")
	if err != nil {
		t.Fatalf("update config: %v", err)
	}
	if updated[0].CurrentVersionNumber != 2 || updated[0].CurrentValue != "10" {
		t.Fatalf("expected v2 with value 10, got v%d=%s", updated[0].CurrentVersionNumber, updated[0].CurrentValue)
	}

	// 3. Compare v1 vs v2.
	diff, err := h.svc.CompareVersions(ctx, h.devActor, h.projectID, retryItemID, 1, 2)
	if err != nil {
		t.Fatalf("compare versions: %v", err)
	}
	if diff.DiffType != DiffModified || diff.OldValue != "3" || diff.NewValue != "10" {
		t.Fatalf("unexpected version diff: %+v", diff)
	}

	// 4. Rollback to v1 -> creates forward v3 (ADR-015).
	rolledBack, err := h.svc.RollbackConfigVersion(ctx, h.adminActor, h.projectID, retryItemID, 1, nil, "revert retries")
	if err != nil {
		t.Fatalf("rollback config: %v", err)
	}
	if rolledBack.CurrentVersionNumber != 3 || rolledBack.CurrentValue != "3" {
		t.Fatalf("expected forward v3 with value 3, got v%d=%s", rolledBack.CurrentVersionNumber, rolledBack.CurrentValue)
	}

	history, err := h.svc.GetKeyVersionHistory(ctx, h.devActor, h.projectID, retryItemID)
	if err != nil {
		t.Fatalf("get version history: %v", err)
	}
	if len(history) != 3 || history[0].RollbackFromVersion == nil || *history[0].RollbackFromVersion != 1 {
		t.Fatalf("expected v3 rollback_from_version=1 at head of history, got %+v", history)
	}
}

func TestServiceEnforcesRBACAndSecretKeyRejection(t *testing.T) {
	ctx := context.Background()
	h := newConfigTestHarness(t)

	// Developer with DEV read-only access cannot write in DEV.
	_, err := h.svc.ApplyBatchMutations(ctx, h.devActor, h.projectID, h.serviceID, h.devEnvID, nil, []KeyMutation{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "debug"},
	}, "unauthorized write")
	if !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected FORBIDDEN for developer write, got %v", err)
	}

	// Direct mutation without ChangeRequest in PROD (required_approvals == 2) is forbidden even for ORG_ADMIN/SERVICE_LEAD.
	leadUserID := uuid.Must(uuid.NewV7())
	h.accessRepo.bindings = append(h.accessRepo.bindings, &access.RoleBinding{
		OrganizationID: h.orgID,
		SubjectType:    access.SubjectUser,
		SubjectID:      leadUserID,
		RoleName:       access.RoleServiceLead,
		ScopeType:      access.ScopeService,
		ScopeID:        h.serviceID,
	})
	leadActor := access.Actor{UserID: leadUserID, OrganizationID: h.orgID}

	_, err = h.svc.ApplyBatchMutations(ctx, leadActor, h.projectID, h.serviceID, h.prodEnvID, nil, []KeyMutation{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "info"},
	}, "bypass attempt")
	if !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected FORBIDDEN when bypassing change request in governed env, got %v", err)
	}

	// With changeReqID set (governed change request apply), PROD mutation succeeds.
	changeID := uuid.Must(uuid.NewV7())
	_, err = h.svc.ApplyBatchMutations(ctx, leadActor, h.projectID, h.serviceID, h.prodEnvID, &changeID, []KeyMutation{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "warn"},
	}, "approved change")
	if err != nil {
		t.Fatalf("expected change-request-backed mutation to succeed, got %v", err)
	}

	// Secret-like keys are rejected.
	_, err = h.svc.ApplyBatchMutations(ctx, h.adminActor, h.projectID, h.serviceID, h.devEnvID, nil, []KeyMutation{
		{Key: "DB_PASSWORD", ValueType: ValueTypeString, Value: "hunter2"},
	}, "bad secret")
	if !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for DB_PASSWORD, got %v", err)
	}

	// Developer with DEV read only cannot compare DEV vs PROD without PROD read permission.
	_, err = h.svc.CompareEnvironments(ctx, h.devActor, h.projectID, h.serviceID, h.devEnvID, h.prodEnvID)
	if !apperror.HasCode(err, apperror.CodeForbidden) {
		t.Fatalf("expected FORBIDDEN comparing against PROD without PROD permission, got %v", err)
	}

	// Admin can compare DEV vs PROD.
	if _, err := h.svc.ApplyBatchMutations(ctx, h.adminActor, h.projectID, h.serviceID, h.devEnvID, nil, []KeyMutation{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "debug"},
	}, "dev log level"); err != nil {
		t.Fatalf("seed dev config: %v", err)
	}
	cmp, err := h.svc.CompareEnvironments(ctx, h.adminActor, h.projectID, h.serviceID, h.devEnvID, h.prodEnvID)
	if err != nil {
		t.Fatalf("compare environments: %v", err)
	}
	if len(cmp.ValueDiffs) != 1 || cmp.ValueDiffs[0].SourceValue != "debug" || cmp.ValueDiffs[0].TargetValue != "warn" {
		t.Fatalf("unexpected environment comparison: %+v", cmp)
	}
}

func TestHandlerRoutesAndRFC9457Errors(t *testing.T) {
	h := newConfigTestHarness(t)
	mux := http.NewServeMux()
	h.handler.RegisterRoutes(mux)

	created, err := h.svc.ApplyBatchMutations(context.Background(), h.adminActor, h.projectID, h.serviceID, h.devEnvID, nil, []KeyMutation{
		{Key: "LOG_LEVEL", ValueType: ValueTypeString, Value: "info"},
	}, "seed")
	if err != nil {
		t.Fatalf("seed config: %v", err)
	}

	// 1. Missing actor -> 401 RFC 9457 Problem.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/configs?service_id="+h.serviceID.String()+"&env_id="+h.devEnvID.String(), nil)
	recNoAuth := httptest.NewRecorder()
	mux.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized || recNoAuth.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("expected 401 problem+json, got %d (%s)", recNoAuth.Code, recNoAuth.Header().Get("Content-Type"))
	}

	// 2. Missing query params -> 422 validation problem.
	reqMissingQuery := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/configs", nil)
	reqMissingQuery = reqMissingQuery.WithContext(access.WithActor(reqMissingQuery.Context(), h.devActor))
	recMissingQuery := httptest.NewRecorder()
	mux.ServeHTTP(recMissingQuery, reqMissingQuery)
	if recMissingQuery.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", recMissingQuery.Code)
	}

	// 3. List configs -> 200.
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/configs?service_id="+h.serviceID.String()+"&env_id="+h.devEnvID.String(), nil)
	reqList = reqList.WithContext(access.WithActor(reqList.Context(), h.devActor))
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recList.Code, recList.Body.String())
	}
	var listEnv httputil.Envelope[[]*ConfigItem]
	if err := json.Unmarshal(recList.Body.Bytes(), &listEnv); err != nil || len(listEnv.Data) != 1 || listEnv.Data[0].CurrentValue != "info" {
		t.Fatalf("unexpected list response: %s (err=%v)", recList.Body.String(), err)
	}

	// 4. Get version history -> 200.
	reqHist := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/configs/"+created[0].ID.String()+"/versions", nil)
	reqHist = reqHist.WithContext(access.WithActor(reqHist.Context(), h.devActor))
	recHist := httptest.NewRecorder()
	mux.ServeHTTP(recHist, reqHist)
	if recHist.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recHist.Code, recHist.Body.String())
	}

	// 5. Compare environments -> 200 for admin.
	reqCmp := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+h.projectID.String()+"/configs/compare?service_id="+h.serviceID.String()+"&base_env_id="+h.devEnvID.String()+"&compare_env_id="+h.prodEnvID.String(), nil)
	reqCmp = reqCmp.WithContext(access.WithActor(reqCmp.Context(), h.adminActor))
	recCmp := httptest.NewRecorder()
	mux.ServeHTTP(recCmp, reqCmp)
	if recCmp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recCmp.Code, recCmp.Body.String())
	}
}

func setupConfigIntegrationDB(t *testing.T) (*pgxpool.Pool, *database.TxManager, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID) {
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

	var orgID, userID, teamID, projectID, devEnvID, serviceID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ($1, $2) RETURNING id`, "cfg-org-"+suffix, "Config Test Org").Scan(&orgID); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO users (organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, $4, true) RETURNING id`, orgID, "cfg-"+suffix+"@example.com", "Config Admin", "hash").Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO teams (organization_id, slug, name) VALUES ($1, $2, $3) RETURNING id`, orgID, "cfg-team-"+suffix, "Config Team").Scan(&teamID); err != nil {
		t.Fatalf("insert team: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO projects (organization_id, slug, name) VALUES ($1, $2, $3) RETURNING id`, orgID, "cfg-proj-"+suffix, "Config Project").Scan(&projectID); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO environments (organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, 'dev', 'Development', 1, false, 0) RETURNING id`, orgID, projectID).Scan(&devEnvID); err != nil {
		t.Fatalf("insert env: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO services (organization_id, project_id, owner_team_id, slug, name) VALUES ($1, $2, $3, 'payment-svc', 'Payment Service') RETURNING id`, orgID, projectID, teamID).Scan(&serviceID); err != nil {
		t.Fatalf("insert service: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM services WHERE id = $1", serviceID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE id = $1", teamID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	return pool, database.NewTxManager(pool), orgID, userID, projectID, devEnvID, serviceID, teamID
}

func TestConfigItemPostgresIntegration(t *testing.T) {
	_, txManager, orgID, userID, projectID, devEnvID, serviceID, _ := setupConfigIntegrationDB(t)

	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)
	accessRepo := access.NewPostgresRepository(txManager)
	authorizer := access.NewAuthorizer(accessRepo)
	svcRepo := service.NewPostgresRepository(txManager)
	envRepo := environment.NewPostgresRepository(txManager)
	configRepo := NewPostgresRepository(txManager)

	cfgSvc := NewService(configRepo, svcRepo, envRepo, authorizer, auditSvc, txManager)
	ctx := context.Background()
	admin := access.Actor{UserID: userID, OrganizationID: orgID, IsSuperAdmin: true}

	// 1. Insert v1.
	created, err := cfgSvc.ApplyBatchMutations(ctx, admin, projectID, serviceID, devEnvID, nil, []KeyMutation{
		{Key: "PAYMENT_RETRY_COUNT", ValueType: ValueTypeNumber, Value: "3", Description: "Retry attempts"},
	}, "initial config")
	if err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	itemID := created[0].ID

	// 2. Update -> v2.
	if _, err := cfgSvc.ApplyBatchMutations(ctx, admin, projectID, serviceID, devEnvID, nil, []KeyMutation{
		{Key: "PAYMENT_RETRY_COUNT", ValueType: ValueTypeNumber, Value: "10"},
	}, "bump retries"); err != nil {
		t.Fatalf("apply v2: %v", err)
	}

	// 3. Rollback to v1 -> v3.
	rb, err := cfgSvc.RollbackConfigVersion(ctx, admin, projectID, itemID, 1, nil, "rollback after test")
	if err != nil {
		t.Fatalf("rollback to v1: %v", err)
	}
	if rb.CurrentVersionNumber != 3 || rb.CurrentValue != "3" {
		t.Fatalf("expected v3 with value 3, got v%d=%s", rb.CurrentVersionNumber, rb.CurrentValue)
	}

	// 4. Verify ListServiceConfigs + ListVersionHistory + Audit hash chain.
	listed, err := cfgSvc.ListServiceConfigs(ctx, admin, projectID, serviceID, devEnvID)
	if err != nil {
		t.Fatalf("list configs: %v", err)
	}
	if len(listed) != 1 || listed[0].CurrentVersionNumber != 3 || listed[0].CurrentValue != "3" {
		t.Fatalf("unexpected listed configs: %+v", listed)
	}

	history, err := cfgSvc.GetKeyVersionHistory(ctx, admin, projectID, itemID)
	if err != nil {
		t.Fatalf("get history: %v", err)
	}
	if len(history) != 3 || history[0].VersionNumber != 3 || history[0].RollbackFromVersion == nil || *history[0].RollbackFromVersion != 1 {
		t.Fatalf("unexpected history: %+v", history)
	}

	verifyRes, err := auditSvc.VerifyHashChain(ctx, orgID)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if !verifyRes.Valid || verifyRes.TotalCount != 3 {
		t.Fatalf("expected 3 valid audit entries, got %+v", verifyRes)
	}
}
