package change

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
	"github.com/PathumSandeepa/iconfigly-api/internal/approval"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/configitem"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/impact"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretref"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/valueobject"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestStateMachineTransitions(t *testing.T) {
	tests := []struct {
		from ChangeStatus
		to   ChangeStatus
		want bool
	}{
		{StatusDraft, StatusPendingApproval, true},
		{StatusDraft, StatusApproved, true},
		{StatusDraft, StatusCancelled, true},
		{StatusDraft, StatusApplied, false},
		{StatusPendingApproval, StatusApproved, true},
		{StatusPendingApproval, StatusRejected, true},
		{StatusPendingApproval, StatusCancelled, true},
		{StatusPendingApproval, StatusApplying, false},
		{StatusPendingApproval, StatusApplied, false},
		{StatusApproved, StatusApplying, true},
		{StatusApproved, StatusRejected, false},
		{StatusApplying, StatusApplied, true},
		{StatusApplying, StatusFailed, true},
		{StatusApplying, StatusCancelled, false},
		{StatusApplied, StatusRolledBack, true},
		{StatusApplied, StatusApproved, false},
		{StatusRejected, StatusApproved, false},
		{StatusFailed, StatusApplying, false},
		{StatusRolledBack, StatusApplied, false},
		{StatusCancelled, StatusPendingApproval, false},
	}

	for _, tt := range tests {
		t.Run(string(tt.from)+"_to_"+string(tt.to), func(t *testing.T) {
			got := CanTransition(tt.from, tt.to)
			if got != tt.want {
				t.Fatalf("CanTransition(%s -> %s): expected %v, got %v", tt.from, tt.to, tt.want, got)
			}
			err := ValidateTransition(tt.from, tt.to)
			if !tt.want && !apperror.HasCode(err, apperror.CodeConflict) {
				t.Fatalf("expected CONFLICT for illegal transition, got %v", err)
			}
			if tt.want && err != nil {
				t.Fatalf("expected nil error for valid transition, got %v", err)
			}
		})
	}
}

type memChangeRepo struct {
	items map[uuid.UUID]*ChangeRequest
}

func newMemChangeRepo() *memChangeRepo {
	return &memChangeRepo{items: make(map[uuid.UUID]*ChangeRequest)}
}

func (m *memChangeRepo) Create(_ context.Context, cr *ChangeRequest) error {
	for _, ex := range m.items {
		if ex.OrganizationID == cr.OrganizationID && ex.IdempotencyKey == cr.IdempotencyKey {
			return apperror.Conflict("a change request with this idempotency key already exists")
		}
	}
	cp := *cr
	m.items[cr.ID] = &cp
	return nil
}

func (m *memChangeRepo) GetByID(_ context.Context, orgID, projectID, changeID uuid.UUID) (*ChangeRequest, error) {
	cr, ok := m.items[changeID]
	if !ok || cr.OrganizationID != orgID || cr.ProjectID != projectID {
		return nil, apperror.NotFound("change request")
	}
	cp := *cr
	return &cp, nil
}

func (m *memChangeRepo) GetByIdempotencyKey(_ context.Context, orgID uuid.UUID, key string) (*ChangeRequest, error) {
	for _, cr := range m.items {
		if cr.OrganizationID == orgID && cr.IdempotencyKey == key {
			cp := *cr
			return &cp, nil
		}
	}
	return nil, apperror.NotFound("change request")
}

func (m *memChangeRepo) List(_ context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*ChangeRequest, error) {
	var out []*ChangeRequest
	for _, cr := range m.items {
		if cr.OrganizationID != orgID || cr.ProjectID != projectID {
			continue
		}
		if filter.EnvironmentID != nil && cr.EnvironmentID != *filter.EnvironmentID {
			continue
		}
		if filter.Status != nil && cr.Status != *filter.Status {
			continue
		}
		if filter.TargetID != nil && cr.TargetID != *filter.TargetID {
			continue
		}
		cp := *cr
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memChangeRepo) Update(_ context.Context, cr *ChangeRequest) error {
	if _, ok := m.items[cr.ID]; !ok {
		return apperror.NotFound("change request")
	}
	cp := *cr
	m.items[cr.ID] = &cp
	return nil
}

type memApprovalRepo struct {
	decisions []*approval.ApprovalDecision
}

func (m *memApprovalRepo) Create(_ context.Context, d *approval.ApprovalDecision) error {
	for _, ex := range m.decisions {
		if ex.ChangeRequestID == d.ChangeRequestID && ex.ApproverUserID == d.ApproverUserID {
			return apperror.Conflict("duplicate vote")
		}
	}
	cp := *d
	m.decisions = append(m.decisions, &cp)
	return nil
}

func (m *memApprovalRepo) ListByChangeRequest(_ context.Context, orgID, changeRequestID uuid.UUID) ([]*approval.ApprovalDecision, error) {
	var out []*approval.ApprovalDecision
	for _, d := range m.decisions {
		if d.OrganizationID == orgID && d.ChangeRequestID == changeRequestID {
			cp := *d
			out = append(out, &cp)
		}
	}
	return out, nil
}

type fakeImpactAnalyzer struct {
	riskLevel impact.RiskLevel
	riskScore int
}

func (f *fakeImpactAnalyzer) ComputeImpact(_ context.Context, input impact.AnalyzeInput) (*impact.ImpactReport, error) {
	return &impact.ImpactReport{
		TargetType:            input.TargetType,
		TargetID:              input.TargetID,
		TargetName:            "payment-service",
		EnvironmentID:         input.EnvironmentID,
		EnvironmentSlug:       "uat",
		DirectServices:        []impact.AffectedServiceNode{},
		TransitiveServices:    []impact.AffectedServiceNode{},
		AffectedTeams:         []impact.AffectedTeamSummary{},
		TotalAffectedServices: 1,
		RiskScore:             f.riskScore,
		RiskLevel:             f.riskLevel,
		ComputedAt:            time.Now().UTC(),
	}, nil
}

type fakeConfigSvc struct {
	items map[string]*configitem.ConfigItem
	calls int
}

func (f *fakeConfigSvc) ApplyBatchMutations(_ context.Context, _ access.Actor, projectID, serviceID, envID uuid.UUID, _ *uuid.UUID, mutations []configitem.KeyMutation, _ string) ([]*configitem.ConfigItem, error) {
	f.calls++
	var out []*configitem.ConfigItem
	for _, m := range mutations {
		key, _ := configitem.NewConfigKey(m.Key)
		it, exists := f.items[key.String()]
		if !exists {
			it, _ = configitem.NewConfigItem(uuid.New(), projectID, envID, serviceID, key, m.ValueType, m.Value, m.Description)
			f.items[key.String()] = it
		} else if m.Delete {
			it.MarkDeleted()
		} else {
			_ = it.ApplyMutation(m.ValueType, m.Value, m.Description)
		}
		out = append(out, it)
	}
	return out, nil
}

func (f *fakeConfigSvc) RollbackConfigVersion(_ context.Context, _ access.Actor, _, configItemID uuid.UUID, targetVersion int, _ *uuid.UUID, _ string) (*configitem.ConfigItem, error) {
	for _, it := range f.items {
		if it.ID == configItemID {
			it.CurrentVersionNumber++
			it.CurrentValue = "rolled_back_to_v" + string(rune('0'+targetVersion))
			return it, nil
		}
	}
	return nil, apperror.NotFound("config item")
}

func (f *fakeConfigSvc) GetByKey(_ context.Context, _, _, _, _ uuid.UUID, key configitem.ConfigKey) (*configitem.ConfigItem, error) {
	if it, ok := f.items[key.String()]; ok {
		cp := *it
		return &cp, nil
	}
	return nil, apperror.NotFound("config item")
}

type fakeResSvc struct {
	meta    map[string]any
	version int
}

func (f *fakeResSvc) ApplyMetadataChange(_ context.Context, _, _, _ uuid.UUID, patch map[string]any, replace bool) (*resource.Resource, map[string]any, error) {
	prev := make(map[string]any, len(f.meta))
	for k, v := range f.meta {
		prev[k] = v
	}
	next := make(map[string]any)
	if !replace {
		for k, v := range f.meta {
			next[k] = v
		}
	}
	for k, v := range patch {
		next[k] = v
	}
	f.meta = next
	f.version++
	return &resource.Resource{ConnectionMetadata: next, Version: f.version}, prev, nil
}

type fakeSecRefSvc struct {
	version int
}

func (f *fakeSecRefSvc) ExecuteRotation(_ context.Context, _ access.Actor, _, secretRefID uuid.UUID, _ *uuid.UUID) (*secretref.SecretRef, error) {
	f.version++
	return &secretref.SecretRef{ID: secretRefID, VersionHint: f.version}, nil
}

type memEnvRepo struct {
	envs map[uuid.UUID]*environment.Environment
}

func (m *memEnvRepo) GetByID(_ context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error) {
	if e, ok := m.envs[envID]; ok && e.OrganizationID == orgID && e.ProjectID == projectID {
		return e, nil
	}
	return nil, apperror.NotFound("environment")
}

type memAccessRepo struct {
	bindings []*access.RoleBinding
}

func (m *memAccessRepo) Create(_ context.Context, _ *access.RoleBinding) error { return nil }
func (m *memAccessRepo) GetByID(_ context.Context, _, _ uuid.UUID) (*access.RoleBinding, error) {
	return nil, nil
}
func (m *memAccessRepo) Delete(_ context.Context, _, _ uuid.UUID) error { return nil }
func (m *memAccessRepo) ListByProject(_ context.Context, _, _ uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}
func (m *memAccessRepo) ListByScope(_ context.Context, _ uuid.UUID, _ access.ScopeType, _ uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}
func (m *memAccessRepo) FindActiveBindingsForActor(_ context.Context, orgID, userID uuid.UUID, _ []uuid.UUID, scopes []access.ScopeRef, _ time.Time) ([]*access.RoleBinding, error) {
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
func (m *memAccessRepo) FindActiveBindingsForScopes(_ context.Context, _ uuid.UUID, _ []access.ScopeRef, _ time.Time) ([]*access.RoleBinding, error) {
	return nil, nil
}

type memOutbox struct {
	events []OutboxEventInput
}

func (m *memOutbox) Enqueue(_ context.Context, event OutboxEventInput) error {
	m.events = append(m.events, event)
	return nil
}

type changeHarness struct {
	orgID     uuid.UUID
	projectID uuid.UUID
	devEnvID  uuid.UUID
	uatEnvID  uuid.UUID
	serviceID uuid.UUID
	resID     uuid.UUID
	alice     access.Actor
	bob       access.Actor
	charlie   access.Actor
	analyzer  *fakeImpactAnalyzer
	cfgSvc    *fakeConfigSvc
	resSvc    *fakeResSvc
	outbox    *memOutbox
	svc       *Service
	handler   *Handler
}

func newChangeHarness(t *testing.T) *changeHarness {
	t.Helper()

	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	serviceID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())

	devSlug, _ := valueobject.NewSlug("dev")
	devEnv, _ := environment.NewEnvironment(orgID, projectID, devSlug, "DEV", 1, false, 0)
	uatSlug, _ := valueobject.NewSlug("uat")
	uatEnv, _ := environment.NewEnvironment(orgID, projectID, uatSlug, "UAT", 3, false, 1)

	aliceID := uuid.Must(uuid.NewV7())
	bobID := uuid.Must(uuid.NewV7())
	charlieID := uuid.Must(uuid.NewV7())

	accessRepo := &memAccessRepo{
		bindings: []*access.RoleBinding{
			{OrganizationID: orgID, SubjectType: access.SubjectUser, SubjectID: aliceID, RoleName: access.RoleEnvAdmin, ScopeType: access.ScopeProject, ScopeID: projectID},
			{OrganizationID: orgID, SubjectType: access.SubjectUser, SubjectID: bobID, RoleName: access.RoleServiceLead, ScopeType: access.ScopeProject, ScopeID: projectID},
			{OrganizationID: orgID, SubjectType: access.SubjectUser, SubjectID: charlieID, RoleName: access.RoleEnvAdmin, ScopeType: access.ScopeProject, ScopeID: projectID},
		},
	}

	analyzer := &fakeImpactAnalyzer{riskLevel: impact.RiskHigh, riskScore: 65}
	cfgSvc := &fakeConfigSvc{items: make(map[string]*configitem.ConfigItem)}
	resSvc := &fakeResSvc{meta: map[string]any{"host": "old-db.internal"}, version: 1}
	secRefSvc := &fakeSecRefSvc{version: 1}
	envRepo := &memEnvRepo{envs: map[uuid.UUID]*environment.Environment{devEnv.ID: devEnv, uatEnv.ID: uatEnv}}
	outbox := &memOutbox{}
	approvalSvc := approval.NewService(&memApprovalRepo{})

	svc := NewService(
		newMemChangeRepo(),
		approvalSvc,
		analyzer,
		cfgSvc,
		cfgSvc,
		resSvc,
		secRefSvc,
		envRepo,
		access.NewAuthorizer(accessRepo),
		nil,
		outbox,
		database.NewTxManager(nil),
	)

	return &changeHarness{
		orgID:     orgID,
		projectID: projectID,
		devEnvID:  devEnv.ID,
		uatEnvID:  uatEnv.ID,
		serviceID: serviceID,
		resID:     resID,
		alice:     access.Actor{UserID: aliceID, OrganizationID: orgID},
		bob:       access.Actor{UserID: bobID, OrganizationID: orgID},
		charlie:   access.Actor{UserID: charlieID, OrganizationID: orgID},
		analyzer:  analyzer,
		cfgSvc:    cfgSvc,
		resSvc:    resSvc,
		outbox:    outbox,
		svc:       svc,
		handler:   NewHandler(svc),
	}
}

func TestChangeServiceGovernanceIdempotencyAndCriticalEscalation(t *testing.T) {
	ctx := context.Background()
	h := newChangeHarness(t)

	// 1. Idempotency-Key deduplication on CreateAndSubmit.
	cmd := CreateChangeCmd{
		EnvironmentID: h.uatEnvID,
		TargetType:    TargetServiceConfig,
		TargetID:      h.serviceID,
		Title:         "Bump retries",
		Reason:        "Handle transient gateway timeouts",
		ProposedChanges: ProposedChangePayload{
			ConfigMutations: []configitem.KeyMutation{
				{Key: "PAYMENT_RETRY_COUNT", ValueType: configitem.ValueTypeNumber, Value: "5"},
			},
		},
	}

	cr1, dedup1, err := h.svc.CreateAndSubmit(ctx, h.alice, h.projectID, "idem-key-0001", cmd)
	if err != nil || dedup1 || cr1.Status != StatusPendingApproval {
		t.Fatalf("expected PENDING_APPROVAL created, got status=%s dedup=%v err=%v", cr1.Status, dedup1, err)
	}

	cr2, dedup2, err := h.svc.CreateAndSubmit(ctx, h.alice, h.projectID, "idem-key-0001", cmd)
	if err != nil || !dedup2 || cr2.ID != cr1.ID {
		t.Fatalf("expected idempotent replay returning %s, got id=%s dedup=%v err=%v", cr1.ID, cr2.ID, dedup2, err)
	}
	if len(h.outbox.events) != 1 {
		t.Fatalf("expected exactly 1 outbox event after idempotent retry, got %d", len(h.outbox.events))
	}

	// 2. Separation of Duties blocks Alice from approving her own request.
	if _, err := h.svc.RecordApprovalDecision(ctx, h.alice, h.projectID, cr1.ID, approval.DecisionApproved, "self"); !apperror.HasCode(err, apperror.CodeSeparationOfDuties) {
		t.Fatalf("expected SEPARATION_OF_DUTIES, got %v", err)
	}

	// 3. Bob approves -> transitions to APPROVED (quorum 1 met).
	approved, err := h.svc.RecordApprovalDecision(ctx, h.bob, h.projectID, cr1.ID, approval.DecisionApproved, "approved")
	if err != nil || approved.Status != StatusApproved {
		t.Fatalf("expected APPROVED, got status=%v err=%v", approved, err)
	}

	// 4. Alice applies -> APPLIED, then rolls back -> ROLLED_BACK.
	applied, err := h.svc.ApplyChangeRequest(ctx, h.alice, h.projectID, cr1.ID)
	if err != nil || applied.Status != StatusApplied {
		t.Fatalf("expected APPLIED, got status=%v err=%v", applied, err)
	}
	rolledBack, err := h.svc.RollbackChangeRequest(ctx, h.alice, h.projectID, cr1.ID, "revert retries")
	if err != nil || rolledBack.Status != StatusRolledBack {
		t.Fatalf("expected ROLLED_BACK, got status=%v err=%v", rolledBack, err)
	}

	// 5. CRITICAL risk in DEV (required_approvals=0) auto-escalates required_approvals to 2.
	h.analyzer.riskLevel = impact.RiskCritical
	h.analyzer.riskScore = 90
	critCR, _, err := h.svc.CreateAndSubmit(ctx, h.alice, h.projectID, "idem-crit-0001", CreateChangeCmd{
		EnvironmentID: h.devEnvID,
		TargetType:    TargetResourceMetadata,
		TargetID:      h.resID,
		Title:         "Update DB host",
		Reason:        "Failover test",
		ProposedChanges: ProposedChangePayload{
			MetadataPatch: map[string]any{"host": "new-db.internal"},
		},
	})
	if err != nil {
		t.Fatalf("create critical change: %v", err)
	}
	if critCR.RequiredApprovals != 2 || critCR.Status != StatusPendingApproval {
		t.Fatalf("expected CRITICAL escalation to required_approvals=2 and PENDING_APPROVAL, got req=%d status=%s", critCR.RequiredApprovals, critCR.Status)
	}

	// 1st approval keeps PENDING_APPROVAL; 2nd transitions to APPROVED.
	step1, err := h.svc.RecordApprovalDecision(ctx, h.bob, h.projectID, critCR.ID, approval.DecisionApproved, "first")
	if err != nil || step1.Status != StatusPendingApproval {
		t.Fatalf("expected PENDING_APPROVAL after 1/2, got %v err=%v", step1, err)
	}
	step2, err := h.svc.RecordApprovalDecision(ctx, h.charlie, h.projectID, critCR.ID, approval.DecisionApproved, "second")
	if err != nil || step2.Status != StatusApproved {
		t.Fatalf("expected APPROVED after 2/2, got %v err=%v", step2, err)
	}
}

func TestChangeHTTPHandlerAndRFC9457Responses(t *testing.T) {
	h := newChangeHarness(t)
	mux := http.NewServeMux()
	h.handler.RegisterRoutes(mux)

	body, _ := json.Marshal(CreateChangeCmd{
		EnvironmentID: h.uatEnvID,
		TargetType:    TargetServiceConfig,
		TargetID:      h.serviceID,
		Title:         "Enable feature flag",
		Reason:        "Rollout v2",
		ProposedChanges: ProposedChangePayload{
			ConfigMutations: []configitem.KeyMutation{
				{Key: "FEATURE_V2", ValueType: configitem.ValueTypeBoolean, Value: "true"},
			},
		},
	})

	// 1. Invalid Idempotency-Key -> 422.
	reqBadIdem := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/change-requests", bytes.NewReader(body))
	reqBadIdem.Header.Set(httputil.IdempotencyKeyHeader, "short")
	reqBadIdem = reqBadIdem.WithContext(access.WithActor(reqBadIdem.Context(), h.alice))
	recBadIdem := httptest.NewRecorder()
	mux.ServeHTTP(recBadIdem, reqBadIdem)
	if recBadIdem.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for short Idempotency-Key, got %d", recBadIdem.Code)
	}

	// 2. Create -> 201 Created, replay -> 200 OK.
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/change-requests", bytes.NewReader(body))
	reqCreate.Header.Set(httputil.IdempotencyKeyHeader, "http-idem-123456")
	reqCreate = reqCreate.WithContext(access.WithActor(reqCreate.Context(), h.alice))
	recCreate := httptest.NewRecorder()
	mux.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var env httputil.Envelope[*ChangeRequest]
	_ = json.Unmarshal(recCreate.Body.Bytes(), &env)

	reqReplay := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/change-requests", bytes.NewReader(body))
	reqReplay.Header.Set(httputil.IdempotencyKeyHeader, "http-idem-123456")
	reqReplay = reqReplay.WithContext(access.WithActor(reqReplay.Context(), h.alice))
	recReplay := httptest.NewRecorder()
	mux.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusOK {
		t.Fatalf("expected 200 on idempotent replay, got %d", recReplay.Code)
	}

	// 3. Self-approval returns 403 RFC 9457 urn:iconfigly:problem:separation-of-duties.
	decBody, _ := json.Marshal(DecisionCmd{Decision: approval.DecisionApproved, Comment: "self"})
	reqSelf := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+h.projectID.String()+"/change-requests/"+env.Data.ID.String()+"/decisions", bytes.NewReader(decBody))
	reqSelf = reqSelf.WithContext(access.WithActor(reqSelf.Context(), h.alice))
	recSelf := httptest.NewRecorder()
	mux.ServeHTTP(recSelf, reqSelf)
	if recSelf.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", recSelf.Code)
	}
	var prob httputil.ProblemDetails
	_ = json.Unmarshal(recSelf.Body.Bytes(), &prob)
	if prob.Type != "urn:iconfigly:problem:separation-of-duties" {
		t.Fatalf("expected problem type separation-of-duties, got %q", prob.Type)
	}
}

func TestChangeRequestFullLifecyclePostgresIntegration(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	pool, err := database.NewPostgres(dbURL)
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)

	ctx := context.Background()
	suffix := uuid.NewString()[:8]

	mustID := func(query string, args ...any) uuid.UUID {
		var id uuid.UUID
		if err := pool.QueryRow(ctx, query, args...).Scan(&id); err != nil {
			t.Fatalf("query %s: %v", query, err)
		}
		return id
	}

	orgID := mustID(`INSERT INTO organizations (slug, name) VALUES ($1, 'Change Int Org') RETURNING id`, "chg-org-"+suffix)
	aliceID := mustID(`INSERT INTO users (organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, 'Alice', 'h', true) RETURNING id`, orgID, "alice-"+suffix+"@example.com")
	bobID := mustID(`INSERT INTO users (organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, 'Bob', 'h', true) RETURNING id`, orgID, "bob-"+suffix+"@example.com")
	teamID := mustID(`INSERT INTO teams (organization_id, slug, name) VALUES ($1, 'pay-team', 'Payments Team') RETURNING id`, orgID)
	projectID := mustID(`INSERT INTO projects (organization_id, slug, name) VALUES ($1, $2, 'Core Banking') RETURNING id`, orgID, "chg-proj-"+suffix)
	uatEnvID := mustID(`INSERT INTO environments (organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, 'uat', 'UAT', 3, false, 1) RETURNING id`, orgID, projectID)
	serviceID := mustID(`INSERT INTO services (organization_id, project_id, owner_team_id, slug, name) VALUES ($1, $2, $3, 'payment-service', 'Payment Service') RETURNING id`, orgID, projectID, teamID)
	resID := mustID(`INSERT INTO resources (organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, 'payments-db', 'Payments DB', 'POSTGRES') RETURNING id`, orgID, projectID, uatEnvID, teamID)
	secRefID := mustID(`INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, provider_type, secret_uri, created_by) VALUES ($1, $2, $3, $4, 'DB_PASSWORD', 'MOCK', 'openbao://secret/uat/payments-db#password', $5) RETURNING id`, orgID, projectID, uatEnvID, resID, aliceID)
	if _, err := pool.Exec(ctx, `INSERT INTO service_resource_bindings (organization_id, project_id, environment_id, service_id, resource_id, access_mode) VALUES ($1, $2, $3, $4, $5, 'READ_WRITE')`, orgID, projectID, uatEnvID, serviceID, resID); err != nil {
		t.Fatalf("bind resource: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM service_resource_bindings WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM resources WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM services WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	txManager := database.NewTxManager(pool)
	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)
	accessRepo := access.NewPostgresRepository(txManager)
	authorizer := access.NewAuthorizer(accessRepo)
	envRepo := environment.NewPostgresRepository(txManager)
	resRepo := resource.NewPostgresRepository(txManager)
	resSvc := resource.NewService(resRepo, nil, authorizer, auditSvc, txManager)
	svcRepo := service.NewPostgresRepository(txManager)
	teamRepo := newFakeTeamRepo(orgID, teamID)
	configRepo := configitem.NewPostgresRepository(txManager)
	configSvc := configitem.NewService(configRepo, svcRepo, envRepo, authorizer, auditSvc, txManager)
	secProvider := secretprovider.NewMockProvider()
	secRefRepo := secretref.NewPostgresRepository(txManager)
	secRefSvc := secretref.NewService(secRefRepo, envRepo, resRepo, svcRepo, secProvider, authorizer, auditSvc, txManager)
	impactAnalyzer := impact.NewAnalyzer(impact.NewPostgresRepository(txManager), svcRepo, resRepo, secRefRepo, envRepo, teamRepo)
	approvalSvc := approval.NewService(approval.NewPostgresRepository(txManager))
	changeSvc := NewService(NewPostgresRepository(txManager), approvalSvc, impactAnalyzer, configSvc, configRepo, resSvc, secRefSvc, envRepo, authorizer, auditSvc, NewPostgresOutboxEnqueuer(txManager), txManager)

	alice := access.Actor{UserID: aliceID, OrganizationID: orgID, IsSuperAdmin: true}
	bob := access.Actor{UserID: bobID, OrganizationID: orgID, IsSuperAdmin: true}

	// Seed initial config PAYMENT_RETRY_COUNT = 3 via an approved change request, then update -> 10 -> rollback -> 3.
	crSeed, _, err := changeSvc.CreateAndSubmit(ctx, alice, projectID, "pg-seed-"+suffix, CreateChangeCmd{
		EnvironmentID: uatEnvID,
		TargetType:    TargetServiceConfig,
		TargetID:      serviceID,
		Title:         "Set initial retries",
		Reason:        "Seed baseline config",
		ProposedChanges: ProposedChangePayload{
			ConfigMutations: []configitem.KeyMutation{
				{Key: "PAYMENT_RETRY_COUNT", ValueType: configitem.ValueTypeNumber, Value: "3"},
			},
		},
	})
	if err != nil {
		t.Fatalf("create seed CR: %v", err)
	}
	if _, err := changeSvc.RecordApprovalDecision(ctx, bob, projectID, crSeed.ID, approval.DecisionApproved, "ok"); err != nil {
		t.Fatalf("approve seed CR: %v", err)
	}
	if _, err := changeSvc.ApplyChangeRequest(ctx, alice, projectID, crSeed.ID); err != nil {
		t.Fatalf("apply seed CR: %v", err)
	}

	// Second CR updates PAYMENT_RETRY_COUNT to 10, gets approved, applied, and rolled back to 3.
	crUpdate, _, err := changeSvc.CreateAndSubmit(ctx, alice, projectID, "pg-upd-"+suffix, CreateChangeCmd{
		EnvironmentID: uatEnvID,
		TargetType:    TargetServiceConfig,
		TargetID:      serviceID,
		Title:         "Update retries to 10",
		Reason:        "Test new retry threshold",
		ProposedChanges: ProposedChangePayload{
			ConfigMutations: []configitem.KeyMutation{
				{Key: "PAYMENT_RETRY_COUNT", ValueType: configitem.ValueTypeNumber, Value: "10"},
			},
		},
	})
	if err != nil {
		t.Fatalf("create update CR: %v", err)
	}
	if _, err := changeSvc.RecordApprovalDecision(ctx, bob, projectID, crUpdate.ID, approval.DecisionApproved, "lgtm"); err != nil {
		t.Fatalf("approve update CR: %v", err)
	}
	if _, err := changeSvc.ApplyChangeRequest(ctx, alice, projectID, crUpdate.ID); err != nil {
		t.Fatalf("apply update CR: %v", err)
	}
	if _, err := changeSvc.RollbackChangeRequest(ctx, alice, projectID, crUpdate.ID, "revert to 3"); err != nil {
		t.Fatalf("rollback update CR: %v", err)
	}

	item, err := configRepo.GetByKey(ctx, orgID, projectID, serviceID, uatEnvID, "PAYMENT_RETRY_COUNT")
	if err != nil || item.CurrentVersionNumber != 3 || item.CurrentValue != "3" {
		t.Fatalf("expected config item rolled back to v3='3', got %+v err=%v", item, err)
	}

	// Secret rotation CR increments secret_refs.version_hint and resources.version.
	crRot, _, err := changeSvc.CreateAndSubmit(ctx, alice, projectID, "pg-rot-"+suffix, CreateChangeCmd{
		EnvironmentID: uatEnvID,
		TargetType:    TargetSecretRotation,
		TargetID:      secRefID,
		Title:         "Rotate payments-db password",
		Reason:        "Quarterly rotation",
		ProposedChanges: ProposedChangePayload{
			RotateSecretRefID: &secRefID,
		},
	})
	if err != nil {
		t.Fatalf("create rotation CR: %v", err)
	}
	if _, err := changeSvc.RecordApprovalDecision(ctx, bob, projectID, crRot.ID, approval.DecisionApproved, "verified window"); err != nil {
		t.Fatalf("approve rotation CR: %v", err)
	}
	if _, err := changeSvc.ApplyChangeRequest(ctx, alice, projectID, crRot.ID); err != nil {
		t.Fatalf("apply rotation CR: %v", err)
	}

	refAfter, err := secRefRepo.GetByID(ctx, orgID, projectID, secRefID)
	if err != nil || refAfter.VersionHint != 2 {
		t.Fatalf("expected secret_ref version_hint=2, got %+v err=%v", refAfter, err)
	}
	resAfter, err := resRepo.GetByID(ctx, orgID, projectID, resID)
	if err != nil || resAfter.Version != 2 {
		t.Fatalf("expected resource version=2, got %+v err=%v", resAfter, err)
	}

	// Verify outbox_events and audit_logs hash chain integrity.
	var outboxCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE organization_id = $1`, orgID).Scan(&outboxCount); err != nil {
		t.Fatalf("count outbox events: %v", err)
	}
	if outboxCount < 9 {
		t.Fatalf("expected >= 9 outbox events across 3 CR lifecycles, got %d", outboxCount)
	}

	verifyRes, err := auditSvc.VerifyHashChain(ctx, orgID)
	if err != nil || !verifyRes.Valid {
		t.Fatalf("expected valid audit hash chain, got %+v err=%v", verifyRes, err)
	}

	var _ *pgxpool.Pool = pool
}

type fakeTeamRepo struct {
	orgID  uuid.UUID
	teamID uuid.UUID
}

func newFakeTeamRepo(orgID, teamID uuid.UUID) *fakeTeamRepo {
	return &fakeTeamRepo{orgID: orgID, teamID: teamID}
}

func (f *fakeTeamRepo) GetByID(_ context.Context, orgID, teamID uuid.UUID) (*team.Team, error) {
	if orgID == f.orgID && teamID == f.teamID {
		s, _ := valueobject.NewSlug("pay-team")
		return &team.Team{ID: teamID, OrganizationID: orgID, Slug: s, Name: "Payments Team"}, nil
	}
	return nil, apperror.NotFound("team")
}

func TestChangeRequestSecretRotationWithOpenBaoRegistry(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	pool, err := database.NewPostgres(dbURL)
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)

	ctx := context.Background()
	suffix := uuid.NewString()[:8]

	mustID := func(query string, args ...any) uuid.UUID {
		var id uuid.UUID
		if err := pool.QueryRow(ctx, query, args...).Scan(&id); err != nil {
			t.Fatalf("query %s: %v", query, err)
		}
		return id
	}

	orgID := mustID(`INSERT INTO organizations (slug, name) VALUES ($1, 'Bao Rot Org') RETURNING id`, "bao-org-"+suffix)
	aliceID := mustID(`INSERT INTO users (organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, 'Alice', 'h', true) RETURNING id`, orgID, "alice-"+suffix+"@example.com")
	bobID := mustID(`INSERT INTO users (organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, 'Bob', 'h', true) RETURNING id`, orgID, "bob-"+suffix+"@example.com")
	teamID := mustID(`INSERT INTO teams (organization_id, slug, name) VALUES ($1, 'pay-team', 'Payments Team') RETURNING id`, orgID)
	projectID := mustID(`INSERT INTO projects (organization_id, slug, name) VALUES ($1, $2, 'Core Banking') RETURNING id`, orgID, "bao-proj-"+suffix)
	uatEnvID := mustID(`INSERT INTO environments (organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, 'uat', 'UAT', 3, false, 1) RETURNING id`, orgID, projectID)
	serviceID := mustID(`INSERT INTO services (organization_id, project_id, owner_team_id, slug, name) VALUES ($1, $2, $3, 'payment-service', 'Payment Service') RETURNING id`, orgID, projectID, teamID)
	resID := mustID(`INSERT INTO resources (organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, 'payments-db', 'Payments DB', 'POSTGRES') RETURNING id`, orgID, projectID, uatEnvID, teamID)
	secRefID := mustID(`INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, provider_type, engine_type, secret_uri, created_by) VALUES ($1, $2, $3, $4, 'DB_PASSWORD', 'OPENBAO', 'KV_V2', 'openbao://secret/uat/payments-db#password', $5) RETURNING id`, orgID, projectID, uatEnvID, resID, aliceID)
	if _, err := pool.Exec(ctx, `INSERT INTO service_resource_bindings (organization_id, project_id, environment_id, service_id, resource_id, access_mode) VALUES ($1, $2, $3, $4, $5, 'READ_WRITE')`, orgID, projectID, uatEnvID, serviceID, resID); err != nil {
		t.Fatalf("bind resource: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM service_resource_bindings WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM resources WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM services WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	txManager := database.NewTxManager(pool)

	const initialBaoSecret = "uat-initial-secret-v1"
	var rotatedBaoSecret string
	baoVersion := 1

	baoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret/data/uat/payments-db" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]any{"password": initialBaoSecret},
					"metadata": map[string]any{"version": baoVersion},
				},
			})
		case http.MethodPost:
			var req struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			rotatedBaoSecret, _ = req.Data["password"].(string)
			baoVersion = 2
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"version": baoVersion},
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer baoSrv.Close()

	baoProv, err := secretprovider.NewOpenBaoProvider(baoSrv.URL, "dev-tok", 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpenBaoProvider: %v", err)
	}
	registry := secretprovider.NewRegistry(secretprovider.ProviderTypeOpenBao, baoProv, secretprovider.NewMockProvider())

	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)
	accessRepo := access.NewPostgresRepository(txManager)
	authorizer := access.NewAuthorizer(accessRepo)
	envRepo := environment.NewPostgresRepository(txManager)
	resRepo := resource.NewPostgresRepository(txManager)
	resSvc := resource.NewService(resRepo, nil, authorizer, auditSvc, txManager)
	svcRepo := service.NewPostgresRepository(txManager)
	teamRepo := newFakeTeamRepo(orgID, teamID)
	configRepo := configitem.NewPostgresRepository(txManager)
	configSvc := configitem.NewService(configRepo, svcRepo, envRepo, authorizer, auditSvc, txManager)
	secRefRepo := secretref.NewPostgresRepository(txManager)
	secRefSvc := secretref.NewService(secRefRepo, envRepo, resRepo, svcRepo, registry, authorizer, auditSvc, txManager)
	impactAnalyzer := impact.NewAnalyzer(impact.NewPostgresRepository(txManager), svcRepo, resRepo, secRefRepo, envRepo, teamRepo)
	approvalSvc := approval.NewService(approval.NewPostgresRepository(txManager))
	changeSvc := NewService(NewPostgresRepository(txManager), approvalSvc, impactAnalyzer, configSvc, configRepo, resSvc, secRefSvc, envRepo, authorizer, auditSvc, NewPostgresOutboxEnqueuer(txManager), txManager)

	alice := access.Actor{UserID: aliceID, OrganizationID: orgID, IsSuperAdmin: true}
	bob := access.Actor{UserID: bobID, OrganizationID: orgID, IsSuperAdmin: true}

	cr, _, err := changeSvc.CreateAndSubmit(ctx, alice, projectID, "bao-rot-"+suffix, CreateChangeCmd{
		EnvironmentID: uatEnvID,
		TargetType:    TargetSecretRotation,
		TargetID:      secRefID,
		Title:         "Rotate payments-db password in OpenBao",
		Reason:        "Scheduled cryptographic rotation",
		ProposedChanges: ProposedChangePayload{
			RotateSecretRefID: &secRefID,
		},
	})
	if err != nil {
		t.Fatalf("create rotation CR: %v", err)
	}
	if _, err := changeSvc.RecordApprovalDecision(ctx, bob, projectID, cr.ID, approval.DecisionApproved, "approved"); err != nil {
		t.Fatalf("approve rotation CR: %v", err)
	}
	applied, err := changeSvc.ApplyChangeRequest(ctx, alice, projectID, cr.ID)
	if err != nil {
		t.Fatalf("apply rotation CR: %v", err)
	}
	if applied.Status != StatusApplied || baoVersion != 2 || rotatedBaoSecret == "" || rotatedBaoSecret == initialBaoSecret {
		t.Fatalf("expected APPLIED status and OpenBao v2 rotation, got status=%s ver=%d", applied.Status, baoVersion)
	}

	refAfter, err := secRefRepo.GetByID(ctx, orgID, projectID, secRefID)
	if err != nil || refAfter.VersionHint != 2 {
		t.Fatalf("expected secret_refs.version_hint=2, got %+v err=%v", refAfter, err)
	}
	resAfter, err := resRepo.GetByID(ctx, orgID, projectID, resID)
	if err != nil || resAfter.Version != 2 {
		t.Fatalf("expected resources.version=2, got %+v err=%v", resAfter, err)
	}

	entries, err := auditRepo.ListAllByOrg(ctx, orgID)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	for _, e := range entries {
		raw, _ := json.Marshal(e.Metadata)
		if strings.Contains(string(raw), initialBaoSecret) || strings.Contains(string(raw), rotatedBaoSecret) {
			t.Fatalf("audit entry %s leaked OpenBao secret value", e.Action)
		}
	}
}
