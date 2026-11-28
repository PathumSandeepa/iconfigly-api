package impact

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretref"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/valueobject"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type memoryImpactRepo struct {
	directByResource map[uuid.UUID][]AffectedServiceNode
	transitiveResult []AffectedServiceNode
}

func (m *memoryImpactRepo) FindDirectBoundServices(_ context.Context, _, _, _, resourceID uuid.UUID) ([]AffectedServiceNode, error) {
	return m.directByResource[resourceID], nil
}

func (m *memoryImpactRepo) FindTransitiveDependentServices(_ context.Context, _, _, _ uuid.UUID, seedServiceIDs []uuid.UUID, _ int) ([]AffectedServiceNode, error) {
	if len(seedServiceIDs) == 0 {
		return nil, nil
	}
	return m.transitiveResult, nil
}

type memSvcRepo struct{ m map[uuid.UUID]*service.Service }

func (r *memSvcRepo) GetByID(_ context.Context, orgID, projectID, id uuid.UUID) (*service.Service, error) {
	if s, ok := r.m[id]; ok && s.OrganizationID == orgID && s.ProjectID == projectID {
		return s, nil
	}
	return nil, apperror.NotFound("service")
}

type memResRepo struct{ m map[uuid.UUID]*resource.Resource }

func (r *memResRepo) GetByID(_ context.Context, orgID, projectID, id uuid.UUID) (*resource.Resource, error) {
	if res, ok := r.m[id]; ok && res.OrganizationID == orgID && res.ProjectID == projectID {
		return res, nil
	}
	return nil, apperror.NotFound("resource")
}

type memSecRefRepo struct{ m map[uuid.UUID]*secretref.SecretRef }

func (r *memSecRefRepo) GetByID(_ context.Context, orgID, projectID, id uuid.UUID) (*secretref.SecretRef, error) {
	if ref, ok := r.m[id]; ok && ref.OrganizationID == orgID && ref.ProjectID == projectID {
		return ref, nil
	}
	return nil, apperror.NotFound("secret reference")
}

type memEnvRepo struct{ m map[uuid.UUID]*environment.Environment }

func (r *memEnvRepo) GetByID(_ context.Context, orgID, projectID, id uuid.UUID) (*environment.Environment, error) {
	if e, ok := r.m[id]; ok && e.OrganizationID == orgID && e.ProjectID == projectID {
		return e, nil
	}
	return nil, apperror.NotFound("environment")
}

type memTeamRepo struct{ m map[uuid.UUID]*team.Team }

func (r *memTeamRepo) GetByID(_ context.Context, orgID, id uuid.UUID) (*team.Team, error) {
	if tm, ok := r.m[id]; ok && tm.OrganizationID == orgID {
		return tm, nil
	}
	return nil, apperror.NotFound("team")
}

func TestRiskLevelThresholdsAndScoreFormula(t *testing.T) {
	tests := []struct {
		name       string
		direct     int
		transitive int
		isProd     bool
		target     ChangeTargetType
		wantScore  int
		wantLevel  RiskLevel
	}{
		{"single service config in DEV", 1, 0, false, TargetServiceConfig, 15, RiskLow},
		{"service config + 1 transitive in DEV", 1, 1, false, TargetServiceConfig, 20, RiskMedium},
		{"resource metadata 1 direct in UAT", 1, 0, false, TargetResourceMetadata, 30, RiskMedium},
		{"centerpiece UAT payments-db rotation (3 direct + 1 transitive)", 3, 1, false, TargetSecretRotation, 65, RiskHigh},
		{"boundary 79 stays HIGH", 4, 1, false, TargetSecretRotation, 80, RiskCritical},
		{"single service config in PROD", 1, 0, true, TargetServiceConfig, 65, RiskHigh},
		{"resource rotation in PROD with 1 direct", 1, 0, true, TargetSecretRotation, 80, RiskCritical},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := computeRiskScore(tt.direct, tt.transitive, tt.isProd, tt.target)
			if score != tt.wantScore {
				t.Fatalf("expected score %d, got %d", tt.wantScore, score)
			}
			level := RiskLevelFromScore(score)
			if level != tt.wantLevel {
				t.Fatalf("expected level %s, got %s", tt.wantLevel, level)
			}
		})
	}
}

func TestAnalyzerComputeImpactDeduplicationAndTeamAggregation(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())

	uatSlug, _ := valueobject.NewSlug("uat")
	uatEnv, _ := environment.NewEnvironment(orgID, projectID, uatSlug, "UAT", 3, false, 1)
	prodSlug, _ := valueobject.NewSlug("prod")
	prodEnv, _ := environment.NewEnvironment(orgID, projectID, prodSlug, "PROD", 4, true, 2)

	payTeamSlug, _ := valueobject.NewSlug("payments-team")
	payTeam, _ := team.NewTeam(orgID, payTeamSlug, "Payments Team", "")
	finTeamSlug, _ := valueobject.NewSlug("finance-team")
	finTeam, _ := team.NewTeam(orgID, finTeamSlug, "Finance Team", "")
	storeTeamSlug, _ := valueobject.NewSlug("storefront-team")
	storeTeam, _ := team.NewTeam(orgID, storeTeamSlug, "Storefront Team", "")

	paySvcSlug, _ := valueobject.NewSlug("payment-service")
	paySvc, _ := service.NewServiceEntity(orgID, projectID, payTeam.ID, paySvcSlug, "Payment Service", "", "", "")
	refSvcSlug, _ := valueobject.NewSlug("refund-service")
	refSvc, _ := service.NewServiceEntity(orgID, projectID, payTeam.ID, refSvcSlug, "Refund Service", "", "", "")
	invSvcSlug, _ := valueobject.NewSlug("invoice-service")
	invSvc, _ := service.NewServiceEntity(orgID, projectID, finTeam.ID, invSvcSlug, "Invoice Service", "", "", "")
	chkSvcSlug, _ := valueobject.NewSlug("checkout-service")
	chkSvc, _ := service.NewServiceEntity(orgID, projectID, storeTeam.ID, chkSvcSlug, "Checkout Service", "", "", "")

	dbSlug, _ := valueobject.NewSlug("payments-db")
	dbRes, _ := resource.NewResource(orgID, projectID, uatEnv.ID, payTeam.ID, dbSlug, "Payments DB", resource.TypePostgres, nil)

	uri, _ := secretref.NewSecretURI("openbao://secret/uat/payments-db#password")
	secRef, _ := secretref.NewSecretRef(orgID, projectID, uatEnv.ID, &dbRes.ID, nil, "DB_PASSWORD", secretref.ProviderMock, uri, nil, nil)

	graphRepo := &memoryImpactRepo{
		directByResource: map[uuid.UUID][]AffectedServiceNode{
			dbRes.ID: {
				{ServiceID: paySvc.ID, Slug: "payment-service", Name: "Payment Service", OwnerTeamID: payTeam.ID, OwnerTeamSlug: "payments-team", OwnerTeamName: "Payments Team", Distance: 1, AccessMode: "READ_WRITE"},
				{ServiceID: refSvc.ID, Slug: "refund-service", Name: "Refund Service", OwnerTeamID: payTeam.ID, OwnerTeamSlug: "payments-team", OwnerTeamName: "Payments Team", Distance: 1, AccessMode: "READ_WRITE"},
				{ServiceID: invSvc.ID, Slug: "invoice-service", Name: "Invoice Service", OwnerTeamID: finTeam.ID, OwnerTeamSlug: "finance-team", OwnerTeamName: "Finance Team", Distance: 1, AccessMode: "READ"},
			},
		},
		transitiveResult: []AffectedServiceNode{
			// Duplicate of direct service (must be ignored in transitive).
			{ServiceID: refSvc.ID, Slug: "refund-service", Name: "Refund Service", OwnerTeamID: payTeam.ID, OwnerTeamSlug: "payments-team", OwnerTeamName: "Payments Team", Distance: 2, DependencyPath: []string{"payment-service", "refund-service"}},
			// Longer path for checkout-service (d=3) vs shorter path (d=2) -> keeps d=2.
			{ServiceID: chkSvc.ID, Slug: "checkout-service", Name: "Checkout Service", OwnerTeamID: storeTeam.ID, OwnerTeamSlug: "storefront-team", OwnerTeamName: "Storefront Team", Distance: 3, DependencyPath: []string{"refund-service", "api-gw", "checkout-service"}},
			{ServiceID: chkSvc.ID, Slug: "checkout-service", Name: "Checkout Service", OwnerTeamID: storeTeam.ID, OwnerTeamSlug: "storefront-team", OwnerTeamName: "Storefront Team", Distance: 2, DependencyPath: []string{"payment-service", "checkout-service"}},
			// Depth > MaxTraversalDepth (d=6) must be filtered out.
			{ServiceID: uuid.Must(uuid.NewV7()), Slug: "too-far", Name: "Too Far", OwnerTeamID: storeTeam.ID, OwnerTeamSlug: "storefront-team", OwnerTeamName: "Storefront Team", Distance: 6},
		},
	}

	analyzer := NewAnalyzer(
		graphRepo,
		&memSvcRepo{m: map[uuid.UUID]*service.Service{paySvc.ID: paySvc}},
		&memResRepo{m: map[uuid.UUID]*resource.Resource{dbRes.ID: dbRes}},
		&memSecRefRepo{m: map[uuid.UUID]*secretref.SecretRef{secRef.ID: secRef}},
		&memEnvRepo{m: map[uuid.UUID]*environment.Environment{uatEnv.ID: uatEnv, prodEnv.ID: prodEnv}},
		&memTeamRepo{m: map[uuid.UUID]*team.Team{payTeam.ID: payTeam, finTeam.ID: finTeam, storeTeam.ID: storeTeam}},
	)

	report, err := analyzer.ComputeImpact(context.Background(), AnalyzeInput{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  uatEnv.ID,
		TargetType:     TargetSecretRotation,
		TargetID:       secRef.ID,
	})
	if err != nil {
		t.Fatalf("compute impact: %v", err)
	}

	if len(report.DirectServices) != 3 {
		t.Fatalf("expected 3 direct services, got %d", len(report.DirectServices))
	}
	if len(report.TransitiveServices) != 1 || report.TransitiveServices[0].Slug != "checkout-service" || report.TransitiveServices[0].Distance != 2 {
		t.Fatalf("unexpected transitive services: %+v", report.TransitiveServices)
	}
	if report.TotalAffectedServices != 4 || report.RiskScore != 65 || report.RiskLevel != RiskHigh {
		t.Fatalf("expected 4 total, score 65 HIGH, got total=%d score=%d level=%s", report.TotalAffectedServices, report.RiskScore, report.RiskLevel)
	}
	if len(report.AffectedTeams) != 3 {
		t.Fatalf("expected 3 deduplicated affected teams, got %d", len(report.AffectedTeams))
	}

	// Verify Payments Team deduplicated and sorted its 2 services.
	var gotPaySlugs []string
	for _, tm := range report.AffectedTeams {
		if tm.TeamSlug == "payments-team" {
			gotPaySlugs = tm.ServiceSlugs
		}
	}
	if !reflect.DeepEqual(gotPaySlugs, []string{"payment-service", "refund-service"}) {
		t.Fatalf("unexpected payments-team service slugs: %v", gotPaySlugs)
	}

	// Verify SERVICE_CONFIG target resolves owner team and computes impact.
	svcReport, err := analyzer.ComputeImpact(context.Background(), AnalyzeInput{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  uatEnv.ID,
		TargetType:     TargetServiceConfig,
		TargetID:       paySvc.ID,
	})
	if err != nil {
		t.Fatalf("compute service config impact: %v", err)
	}
	if len(svcReport.DirectServices) != 1 || svcReport.DirectServices[0].OwnerTeamSlug != "payments-team" {
		t.Fatalf("unexpected service config direct node: %+v", svcReport.DirectServices)
	}

	// Verify environment mismatch validation for resource/secretref.
	_, err = analyzer.ComputeImpact(context.Background(), AnalyzeInput{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  prodEnv.ID,
		TargetType:     TargetResourceMetadata,
		TargetID:       dbRes.ID,
	})
	if !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error on environment mismatch, got %v", err)
	}
}

func TestAnalyzerValidationErrors(t *testing.T) {
	analyzer := NewAnalyzer(nil, nil, nil, nil, nil, nil)
	_, err := analyzer.ComputeImpact(context.Background(), AnalyzeInput{TargetType: ChangeTargetType("INVALID")})
	if !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error, got %v", err)
	}
}

func TestImpactPostgresRecursiveCTEAndCyclePrevention(t *testing.T) {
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

	var orgID, userID, payTeamID, finTeamID, storeTeamID, projectID, uatEnvID, dbResID, secRefID uuid.UUID
	mustQueryID := func(query string, args ...any) uuid.UUID {
		var id uuid.UUID
		if err := pool.QueryRow(ctx, query, args...).Scan(&id); err != nil {
			t.Fatalf("query %s: %v", query, err)
		}
		return id
	}

	orgID = mustQueryID(`INSERT INTO organizations (slug, name) VALUES ($1, $2) RETURNING id`, "imp-org-"+suffix, "Impact Org")
	userID = mustQueryID(`INSERT INTO users (organization_id, email, full_name, password_hash) VALUES ($1, $2, 'Imp User', 'hash') RETURNING id`, orgID, "imp-"+suffix+"@example.com")
	payTeamID = mustQueryID(`INSERT INTO teams (organization_id, slug, name) VALUES ($1, 'payments-team', 'Payments Team') RETURNING id`, orgID)
	finTeamID = mustQueryID(`INSERT INTO teams (organization_id, slug, name) VALUES ($1, 'finance-team', 'Finance Team') RETURNING id`, orgID)
	storeTeamID = mustQueryID(`INSERT INTO teams (organization_id, slug, name) VALUES ($1, 'storefront-team', 'Storefront Team') RETURNING id`, orgID)
	projectID = mustQueryID(`INSERT INTO projects (organization_id, slug, name) VALUES ($1, $2, 'Core Banking') RETURNING id`, orgID, "core-"+suffix)
	uatEnvID = mustQueryID(`INSERT INTO environments (organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, 'uat', 'UAT', 3, false, 1) RETURNING id`, orgID, projectID)
	dbResID = mustQueryID(`INSERT INTO resources (organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, 'payments-db', 'Payments DB', 'POSTGRES') RETURNING id`, orgID, projectID, uatEnvID, payTeamID)
	secRefID = mustQueryID(`INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, provider_type, secret_uri, created_by) VALUES ($1, $2, $3, $4, 'DB_PASSWORD', 'MOCK', 'openbao://secret/uat/payments-db#password', $5) RETURNING id`, orgID, projectID, uatEnvID, dbResID, userID)

	createSvc := func(teamID uuid.UUID, slug, name string) uuid.UUID {
		return mustQueryID(`INSERT INTO services (organization_id, project_id, owner_team_id, slug, name) VALUES ($1, $2, $3, $4, $5) RETURNING id`, orgID, projectID, teamID, slug, name)
	}

	paySvcID := createSvc(payTeamID, "payment-service", "Payment Service")
	refSvcID := createSvc(payTeamID, "refund-service", "Refund Service")
	invSvcID := createSvc(finTeamID, "invoice-service", "Invoice Service")
	chkSvcID := createSvc(storeTeamID, "checkout-service", "Checkout Service")
	hop3ID := createSvc(storeTeamID, "hop3-service", "Hop 3 Service")
	hop4ID := createSvc(storeTeamID, "hop4-service", "Hop 4 Service")
	hop5ID := createSvc(storeTeamID, "hop5-service", "Hop 5 Service")
	hop6ID := createSvc(storeTeamID, "hop6-service", "Hop 6 Service")

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM service_resource_bindings WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM service_dependencies WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM secret_refs WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM resources WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM services WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	bindRes := func(svcID uuid.UUID, mode string) {
		if _, err := pool.Exec(ctx, `INSERT INTO service_resource_bindings (organization_id, project_id, environment_id, service_id, resource_id, access_mode) VALUES ($1, $2, $3, $4, $5, $6)`, orgID, projectID, uatEnvID, svcID, dbResID, mode); err != nil {
			t.Fatalf("bind resource: %v", err)
		}
	}
	addDep := func(callerID, calleeID uuid.UUID) {
		if _, err := pool.Exec(ctx, `INSERT INTO service_dependencies (organization_id, project_id, environment_id, caller_service_id, callee_service_id, protocol) VALUES ($1, $2, $3, $4, $5, 'HTTP')`, orgID, projectID, uatEnvID, callerID, calleeID); err != nil {
			t.Fatalf("add dependency: %v", err)
		}
	}

	// Direct bindings (d=1): payment, refund, invoice.
	bindRes(paySvcID, "READ_WRITE")
	bindRes(refSvcID, "READ_WRITE")
	bindRes(invSvcID, "READ")

	// Transitive chain d=2..6 plus a cycle (hop3 -> checkout -> payment -> hop3) to prove termination.
	addDep(chkSvcID, paySvcID) // d=2
	addDep(hop3ID, chkSvcID)   // d=3
	addDep(hop4ID, hop3ID)     // d=4
	addDep(hop5ID, hop4ID)     // d=5
	addDep(hop6ID, hop5ID)     // d=6 (beyond maxDepth=5)
	addDep(paySvcID, hop3ID)   // cycle back into direct seed!

	txManager := database.NewTxManager(pool)
	analyzer := NewAnalyzer(
		NewPostgresRepository(txManager),
		service.NewPostgresRepository(txManager),
		resource.NewPostgresRepository(txManager),
		secretref.NewPostgresRepository(txManager),
		environment.NewPostgresRepository(txManager),
		team.NewPostgresRepository(txManager),
	)

	report, err := analyzer.ComputeImpact(ctx, AnalyzeInput{
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  uatEnvID,
		TargetType:     TargetSecretRotation,
		TargetID:       secRefID,
	})
	if err != nil {
		t.Fatalf("compute impact on postgres graph: %v", err)
	}

	if len(report.DirectServices) != 3 {
		t.Fatalf("expected 3 direct services, got %d", len(report.DirectServices))
	}
	if len(report.TransitiveServices) != 4 {
		t.Fatalf("expected 4 transitive services (depths 2,3,4,5; excluding depth 6 and cycle seed), got %d: %+v", len(report.TransitiveServices), report.TransitiveServices)
	}

	// Verify exact distances & paths, and that hop6 is absent.
	wantTransitive := []struct {
		slug string
		dist int
	}{
		{"checkout-service", 2},
		{"hop3-service", 3},
		{"hop4-service", 4},
		{"hop5-service", 5},
	}
	for i, w := range wantTransitive {
		got := report.TransitiveServices[i]
		if got.Slug != w.slug || got.Distance != w.dist {
			t.Fatalf("transitive[%d]: expected (%s, d=%d), got (%s, d=%d)", i, w.slug, w.dist, got.Slug, got.Distance)
		}
	}

	// RiskScore = (3*15) + (4*5) + (0*50) + (1*15) = 45 + 20 + 0 + 15 = 80 -> CRITICAL.
	if report.RiskScore != 80 || report.RiskLevel != RiskCritical {
		t.Fatalf("expected score 80 CRITICAL, got score=%d level=%s", report.RiskScore, report.RiskLevel)
	}
	if len(report.AffectedTeams) != 3 {
		t.Fatalf("expected 3 affected teams, got %d", len(report.AffectedTeams))
	}

	// Ensure unused var warning avoided if pgxpool unused.
	var _ *pgxpool.Pool = pool
}
