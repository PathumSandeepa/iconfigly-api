package service

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/binding"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/valueobject"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/google/uuid"
)

type memoryServiceRepo struct {
	services map[uuid.UUID]*Service
	metrics  ContextMetrics
}

func newMemoryServiceRepo() *memoryServiceRepo {
	return &memoryServiceRepo{services: make(map[uuid.UUID]*Service)}
}

func (m *memoryServiceRepo) GetContextMetrics(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) (ContextMetrics, error) {
	return m.metrics, nil
}

func (m *memoryServiceRepo) Create(ctx context.Context, s *Service) error {
	for _, ex := range m.services {
		if ex.ProjectID == s.ProjectID && ex.Slug == s.Slug {
			return apperror.Conflict("service with this slug already exists in project")
		}
	}
	m.services[s.ID] = s
	return nil
}

func (m *memoryServiceRepo) GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*Service, error) {
	s, ok := m.services[serviceID]
	if !ok || s.OrganizationID != orgID || s.ProjectID != projectID {
		return nil, apperror.NotFound("service")
	}
	return s, nil
}

func (m *memoryServiceRepo) GetBySlug(ctx context.Context, orgID, projectID uuid.UUID, slug valueobject.Slug) (*Service, error) {
	for _, s := range m.services {
		if s.OrganizationID == orgID && s.ProjectID == projectID && s.Slug == slug {
			return s, nil
		}
	}
	return nil, apperror.NotFound("service")
}

func (m *memoryServiceRepo) ListByProject(
	ctx context.Context,
	orgID, projectID uuid.UUID,
	ownerTeamID *uuid.UUID,
	search string,
) ([]*Service, error) {
	var list []*Service
	for _, s := range m.services {
		if s.OrganizationID != orgID || s.ProjectID != projectID {
			continue
		}
		if ownerTeamID != nil && s.OwnerTeamID != *ownerTeamID {
			continue
		}
		if search != "" {
			if !strings.Contains(s.Name, search) && !strings.Contains(s.Slug.String(), search) {
				continue
			}
		}
		list = append(list, s)
	}
	return list, nil
}

type memoryTeamRepo struct {
	teams map[uuid.UUID]*team.Team
}

func newMemoryTeamRepo() *memoryTeamRepo {
	return &memoryTeamRepo{teams: make(map[uuid.UUID]*team.Team)}
}

func (m *memoryTeamRepo) GetByID(ctx context.Context, orgID, teamID uuid.UUID) (*team.Team, error) {
	t, ok := m.teams[teamID]
	if !ok || t.OrganizationID != orgID {
		return nil, apperror.NotFound("team")
	}
	return t, nil
}

type memoryEnvRepo struct {
	envs map[uuid.UUID]*environment.Environment
}

func newMemoryEnvRepo() *memoryEnvRepo {
	return &memoryEnvRepo{envs: make(map[uuid.UUID]*environment.Environment)}
}

func (m *memoryEnvRepo) GetByID(ctx context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error) {
	e, ok := m.envs[envID]
	if !ok || e.OrganizationID != orgID || e.ProjectID != projectID {
		return nil, apperror.NotFound("environment")
	}
	return e, nil
}

func (m *memoryEnvRepo) GetBySlug(ctx context.Context, orgID, projectID uuid.UUID, slug valueobject.Slug) (*environment.Environment, error) {
	for _, e := range m.envs {
		if e.OrganizationID == orgID && e.ProjectID == projectID && e.Slug == slug {
			return e, nil
		}
	}
	return nil, apperror.NotFound("environment")
}

type memoryBindingRepo struct {
	boundResources []*binding.BoundResourceView
	upstream       []*binding.ServiceDependencyView
	downstream     []*binding.ServiceDependencyView
}

func (m *memoryBindingRepo) ListBoundResourcesByService(ctx context.Context, serviceID, envID uuid.UUID) ([]*binding.BoundResourceView, error) {
	return m.boundResources, nil
}

func (m *memoryBindingRepo) ListDependenciesForService(ctx context.Context, serviceID, envID uuid.UUID) ([]*binding.ServiceDependencyView, []*binding.ServiceDependencyView, error) {
	return m.upstream, m.downstream, nil
}

type memoryAuditRepo struct {
	entries []*audit.AuditEntry
}

func (m *memoryAuditRepo) ListPaginated(ctx context.Context, filter audit.QueryFilter) ([]*audit.AuditEntry, error) {
	return m.entries, nil
}

type mockAccessRepo struct{}

func (m *mockAccessRepo) Create(ctx context.Context, b *access.RoleBinding) error {
	return nil
}

func (m *mockAccessRepo) GetByID(ctx context.Context, orgID uuid.UUID, id uuid.UUID) (*access.RoleBinding, error) {
	return nil, nil
}

func (m *mockAccessRepo) Delete(ctx context.Context, orgID uuid.UUID, id uuid.UUID) error {
	return nil
}

func (m *mockAccessRepo) ListByProject(ctx context.Context, orgID uuid.UUID, projectID uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}

func (m *mockAccessRepo) ListByScope(ctx context.Context, orgID uuid.UUID, scopeType access.ScopeType, scopeID uuid.UUID) ([]*access.RoleBinding, error) {
	return nil, nil
}

func (m *mockAccessRepo) FindActiveBindingsForActor(ctx context.Context, orgID uuid.UUID, userID uuid.UUID, teamIDs []uuid.UUID, scopes []access.ScopeRef, now time.Time) ([]*access.RoleBinding, error) {
	return []*access.RoleBinding{
		{
			OrganizationID: orgID,
			SubjectType:    access.SubjectUser,
			SubjectID:      userID,
			RoleName:       access.RoleOrgAdmin,
			ScopeType:      access.ScopeOrg,
			ScopeID:        orgID,
		},
	}, nil
}

func (m *mockAccessRepo) FindActiveBindingsForScopes(ctx context.Context, orgID uuid.UUID, scopes []access.ScopeRef, now time.Time) ([]*access.RoleBinding, error) {
	return nil, nil
}

func TestServiceServiceCreateAndList(t *testing.T) {
	ctx := context.Background()
	orgID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())

	svcRepo := newMemoryServiceRepo()
	teamRepo := newMemoryTeamRepo()
	envRepo := newMemoryEnvRepo()
	bindingRepo := &memoryBindingRepo{}
	auditRepo := &memoryAuditRepo{}
	authorizer := access.NewAuthorizer(&mockAccessRepo{})
	txManager := database.NewTxManager(nil)

	teamSlug, _ := valueobject.NewSlug("payments-team")
	ownerTeam, _ := team.NewTeam(orgID, teamSlug, "Payments Team", "Owner")
	teamRepo.teams[ownerTeam.ID] = ownerTeam

	svc := NewService(svcRepo, teamRepo, envRepo, bindingRepo, auditRepo, authorizer, nil, txManager)

	adminActor := access.Actor{
		UserID:         uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		IsSuperAdmin:   true,
	}

	created, err := svc.CreateService(ctx, adminActor, projID, CreateServiceCmd{
		OwnerTeamID: ownerTeam.ID,
		Slug:        "payment-service",
		Name:        "Payment Service",
		Description: "Handles checkout transactions",
		RepoURL:     "https://github.com/org/payment-service",
		RunbookURL:  "https://wiki.org/payment-service",
	})
	if err != nil {
		t.Fatalf("unexpected error creating service: %v", err)
	}

	if created.Name != "Payment Service" {
		t.Fatalf("expected name Payment Service, got %s", created.Name)
	}

	_, err = svc.CreateService(ctx, adminActor, projID, CreateServiceCmd{
		OwnerTeamID: ownerTeam.ID,
		Slug:        "payment-service",
		Name:        "Duplicate Service",
	})
	if err == nil {
		t.Fatalf("expected conflict error on duplicate slug, got nil")
	}

	list, err := svc.ListServices(ctx, adminActor, projID, nil, "")
	if err != nil {
		t.Fatalf("list services: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 service, got %d", len(list))
	}
}

func TestServiceServiceGetEnvironmentContext(t *testing.T) {
	ctx := context.Background()
	orgID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())

	svcRepo := newMemoryServiceRepo()
	teamRepo := newMemoryTeamRepo()
	envRepo := newMemoryEnvRepo()
	bindingRepo := &memoryBindingRepo{}
	auditRepo := &memoryAuditRepo{}
	authorizer := access.NewAuthorizer(&mockAccessRepo{})
	txManager := database.NewTxManager(nil)

	teamSlug, _ := valueobject.NewSlug("payments-team")
	ownerTeam, _ := team.NewTeam(orgID, teamSlug, "Payments Team", "Owner")
	teamRepo.teams[ownerTeam.ID] = ownerTeam

	uatSlug, _ := valueobject.NewSlug("uat")
	uatEnv, _ := environment.NewEnvironment(orgID, projID, uatSlug, "User Acceptance Testing", 3, false, 1)
	envRepo.envs[uatEnv.ID] = uatEnv

	serviceSlug, _ := valueobject.NewSlug("payment-service")
	paymentSvc, _ := NewServiceEntity(orgID, projID, ownerTeam.ID, serviceSlug, "Payment Service", "Desc", "", "")
	svcRepo.services[paymentSvc.ID] = paymentSvc
	svcRepo.metrics = ContextMetrics{
		ActiveConfigVersion: 4,
		SecretRefCount:      2,
		PendingChangesCount: 1,
	}

	bindingRepo.boundResources = []*binding.BoundResourceView{
		{
			BindingID:    uuid.Must(uuid.NewV7()),
			ResourceID:   uuid.Must(uuid.NewV7()),
			ResourceSlug: "payments-db",
			ResourceName: "Payments PostgreSQL DB",
			ResourceType: "POSTGRES",
			AccessMode:   "READ_WRITE",
		},
	}

	bindingRepo.downstream = []*binding.ServiceDependencyView{
		{
			DependencyID: uuid.Must(uuid.NewV7()),
			ServiceID:    uuid.Must(uuid.NewV7()),
			ServiceSlug:  "fraud-service",
			ServiceName:  "Fraud Detection Service",
			Protocol:     "GRPC",
		},
	}

	svc := NewService(svcRepo, teamRepo, envRepo, bindingRepo, auditRepo, authorizer, nil, txManager)

	adminActor := access.Actor{
		UserID:         uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		IsSuperAdmin:   true,
	}

	contextView, err := svc.GetServiceEnvironmentContext(ctx, adminActor, projID, "payment-service", "uat")
	if err != nil {
		t.Fatalf("unexpected error getting service context: %v", err)
	}

	if contextView.Service.Name != "Payment Service" {
		t.Fatalf("expected service name Payment Service, got %s", contextView.Service.Name)
	}
	if contextView.OwnerTeam.Name != "Payments Team" {
		t.Fatalf("expected owner team Payments Team, got %s", contextView.OwnerTeam.Name)
	}
	if contextView.Environment.Slug != "uat" {
		t.Fatalf("expected environment uat, got %s", contextView.Environment.Slug)
	}
	if len(contextView.BoundResources) != 1 {
		t.Fatalf("expected 1 bound resource, got %d", len(contextView.BoundResources))
	}
	if len(contextView.DownstreamDependencies) != 1 {
		t.Fatalf("expected 1 downstream dependency, got %d", len(contextView.DownstreamDependencies))
	}
	if contextView.CallerEffectiveRole != "ORG_ADMIN" {
		t.Fatalf("expected effective role ORG_ADMIN, got %s", contextView.CallerEffectiveRole)
	}
	if contextView.ActiveConfigVersion != 4 || contextView.SecretRefCount != 2 || contextView.PendingChangesCount != 1 {
		t.Fatalf("unexpected enriched context metrics: %+v", contextView)
	}
}

func TestPostgresServiceRepo_GetContextMetricsIntegration(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL service context metrics test")
	}
	pool, err := database.NewPostgres(dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	ctx := context.Background()
	orgID := uuid.Must(uuid.NewV7())
	userID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())
	envID := uuid.Must(uuid.NewV7())
	svcID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())
	secretID := uuid.Must(uuid.NewV7())

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})

	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Metrics Org')`, orgID, "org-"+orgID.String()); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, 'Dev', 'hash', true)`, userID, orgID, "dev-"+userID.String()+"@example.com"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO teams (id, organization_id, slug, name, description) VALUES ($1, $2, $3, 'Payments', '')`, teamID, orgID, "team-"+teamID.String()); err != nil {
		t.Fatalf("seed team: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, organization_id, slug, name, description) VALUES ($1, $2, $3, 'Core', '')`, projID, orgID, "proj-"+projID.String()); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO environments (id, organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, $3, 'uat', 'UAT', 2, false, 1)`, envID, orgID, projID); err != nil {
		t.Fatalf("seed env: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO services (id, organization_id, project_id, owner_team_id, slug, name, description) VALUES ($1, $2, $3, $4, 'payment-svc', 'Payment Svc', '')`, svcID, orgID, projID, teamID); err != nil {
		t.Fatalf("seed service: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resources (id, organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, $5, 'payments-db', 'Payments DB', 'POSTGRES')`, resID, orgID, projID, envID, teamID); err != nil {
		t.Fatalf("seed resource: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO service_resource_bindings (id, organization_id, project_id, environment_id, service_id, resource_id, access_mode) VALUES ($1, $2, $3, $4, $5, $6, 'READ_WRITE')`, uuid.Must(uuid.NewV7()), orgID, projID, envID, svcID, resID); err != nil {
		t.Fatalf("seed binding: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO config_items (id, organization_id, project_id, environment_id, service_id, config_key, value_type, current_version_number) VALUES ($1, $2, $3, $4, $5, 'LOG_LEVEL', 'STRING', 5)`, uuid.Must(uuid.NewV7()), orgID, projID, envID, svcID); err != nil {
		t.Fatalf("seed config_item: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO secret_refs (id, organization_id, project_id, environment_id, resource_id, ref_key, provider_type, secret_uri, version_hint) VALUES ($1, $2, $3, $4, $5, 'DB_PASSWORD', 'MOCK', 'openbao://secret/uat/payments-db#password', 2)`, secretID, orgID, projID, envID, resID); err != nil {
		t.Fatalf("seed bound secret_ref: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO secret_refs (id, organization_id, project_id, environment_id, service_id, ref_key, provider_type, secret_uri, version_hint) VALUES ($1, $2, $3, $4, $5, 'API_TOKEN', 'MOCK', 'openbao://secret/uat/payment-svc#token', 1)`, uuid.Must(uuid.NewV7()), orgID, projID, envID, svcID); err != nil {
		t.Fatalf("seed service secret_ref: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO change_requests (id, organization_id, project_id, environment_id, target_type, target_id, title, reason, status, proposed_changes, requested_by, idempotency_key) VALUES ($1, $2, $3, $4, 'SECRET_ROTATION', $5, 'Rotate DB secret', 'Quarterly rotation', 'PENDING_APPROVAL', '{}'::jsonb, $6, $7)`, uuid.Must(uuid.NewV7()), orgID, projID, envID, secretID, userID, "idem-"+uuid.NewString()); err != nil {
		t.Fatalf("seed pending secret rotation CR: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO change_requests (id, organization_id, project_id, environment_id, target_type, target_id, title, reason, status, proposed_changes, requested_by, idempotency_key) VALUES ($1, $2, $3, $4, 'SERVICE_CONFIG', $5, 'Old applied CR', 'Applied earlier', 'APPLIED', '{}'::jsonb, $6, $7)`, uuid.Must(uuid.NewV7()), orgID, projID, envID, svcID, userID, "idem-"+uuid.NewString()); err != nil {
		t.Fatalf("seed applied CR: %v", err)
	}

	repo := NewPostgresRepository(database.NewTxManager(pool))
	metrics, err := repo.GetContextMetrics(ctx, orgID, projID, svcID, envID)
	if err != nil {
		t.Fatalf("GetContextMetrics: %v", err)
	}
	if metrics.ActiveConfigVersion != 5 {
		t.Fatalf("expected ActiveConfigVersion 5, got %d", metrics.ActiveConfigVersion)
	}
	if metrics.SecretRefCount != 2 {
		t.Fatalf("expected SecretRefCount 2 (1 direct + 1 bound resource), got %d", metrics.SecretRefCount)
	}
	if metrics.PendingChangesCount != 1 {
		t.Fatalf("expected PendingChangesCount 1, got %d", metrics.PendingChangesCount)
	}
}
