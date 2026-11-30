package access

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/google/uuid"
)

type memoryBreakGlassRepo struct {
	reqRepo *memoryAccessReqRepo
	entries []*audit.AuditEntry
}

func (m *memoryBreakGlassRepo) CountRecentBreakGlassByUser(_ context.Context, orgID, userID uuid.UUID, since time.Time) (int, error) {
	count := 0
	for _, req := range m.reqRepo.requests {
		if req.OrganizationID == orgID && req.RequesterUserID == userID && req.IsBreakGlass && !req.CreatedAt.Before(since) {
			count++
		}
	}
	return count, nil
}

func (m *memoryBreakGlassRepo) ListAuditEntriesInWindow(_ context.Context, orgID, actorUserID uuid.UUID, from, to time.Time) ([]*audit.AuditEntry, error) {
	var out []*audit.AuditEntry
	for _, e := range m.entries {
		if e.OrganizationID == orgID && e.ActorUserID != nil && *e.ActorUserID == actorUserID &&
			!e.CreatedAt.Before(from) && !e.CreatedAt.After(to) {
			out = append(out, e)
		}
	}
	return out, nil
}

func TestBreakGlassRBACAndDomainValidation(t *testing.T) {
	if !HasPermission(RoleOrgAdmin, VerbAccessBreakGlass, ScopeResource) ||
		!HasPermission(RoleOrgAdmin, VerbAccessPostIncidentReview, ScopeResource) {
		t.Fatal("ORG_ADMIN must have both break_glass and post_incident_review")
	}
	if !HasPermission(RoleEnvAdmin, VerbAccessBreakGlass, ScopeResource) ||
		!HasPermission(RoleEnvAdmin, VerbAccessPostIncidentReview, ScopeResource) {
		t.Fatal("ENV_ADMIN must have both break_glass and post_incident_review")
	}
	if !HasPermission(RoleServiceLead, VerbAccessBreakGlass, ScopeService) {
		t.Fatal("SERVICE_LEAD must have access.break_glass")
	}
	if HasPermission(RoleServiceLead, VerbAccessPostIncidentReview, ScopeService) {
		t.Fatal("SERVICE_LEAD must not have access.post_incident_review")
	}
	if HasPermission(RoleDeveloper, VerbAccessBreakGlass, ScopeResource) ||
		HasPermission(RoleViewer, VerbAccessBreakGlass, ScopeResource) {
		t.Fatal("DEVELOPER and VIEWER must not have access.break_glass without explicit binding")
	}

	orgID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())
	envID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())
	userID := uuid.Must(uuid.NewV7())
	now := time.Now().UTC()

	// Duration > 60m rejected
	if _, err := NewBreakGlassAccessRequest(orgID, projID, envID, userID, ScopeResource, resID, RoleViewer, 61, 60, "INC-2026-0842", "Production database outage requires urgent read access", now); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for duration > 60m, got %v", err)
	}
	// Duration < 15m rejected
	if _, err := NewBreakGlassAccessRequest(orgID, projID, envID, userID, ScopeResource, resID, RoleViewer, 10, 60, "INC-2026-0842", "Production database outage requires urgent read access", now); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for duration < 15m, got %v", err)
	}
	// Invalid incident ticket rejected
	if _, err := NewBreakGlassAccessRequest(orgID, projID, envID, userID, ScopeResource, resID, RoleViewer, 30, 60, "BADTICKET", "Production database outage requires urgent read access", now); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for invalid ticket format, got %v", err)
	}
	// Short reason (<20 chars) rejected
	if _, err := NewBreakGlassAccessRequest(orgID, projID, envID, userID, ScopeResource, resID, RoleViewer, 30, 60, "INC-2026-0842", "Need prod access", now); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected validation error for short reason, got %v", err)
	}

	valid, err := NewBreakGlassAccessRequest(orgID, projID, envID, userID, ScopeResource, resID, RoleViewer, 45, 60, "inc-2026-0842", "Sev-1 checkout outage requires immediate prod DB read", now)
	if err != nil {
		t.Fatalf("expected valid Break-Glass request, got %v", err)
	}
	if !valid.IsBreakGlass || valid.Status != AccessRequestActive || valid.PostIncidentStatus != PostIncidentPendingReview || valid.IncidentTicketID != "INC-2026-0842" {
		t.Fatalf("unexpected Break-Glass defaults: %+v", valid)
	}
}

type memoryOutboxEnqueuer struct {
	events []OutboxEventInput
}

func (m *memoryOutboxEnqueuer) Enqueue(_ context.Context, ev OutboxEventInput) error {
	m.events = append(m.events, ev)
	return nil
}

func TestBreakGlassRateLimitAndSeparationOfDuties(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())
	envID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())
	leadID := uuid.Must(uuid.NewV7())
	adminID := uuid.Must(uuid.NewV7())

	repo := newMemoryAccessRepo()
	reqRepo := newMemoryAccessReqRepo()
	bgRepo := &memoryBreakGlassRepo{reqRepo: reqRepo}
	outbox := &memoryOutboxEnqueuer{}
	ctx := context.Background()

	_ = repo.Create(ctx, &RoleBinding{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		SubjectType:    SubjectUser,
		SubjectID:      leadID,
		RoleName:       RoleServiceLead,
		ScopeType:      ScopeEnvironment,
		ScopeID:        envID,
	})
	_ = repo.Create(ctx, &RoleBinding{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		SubjectType:    SubjectUser,
		SubjectID:      adminID,
		RoleName:       RoleEnvAdmin,
		ScopeType:      ScopeEnvironment,
		ScopeID:        envID,
	})

	svc := NewServiceWithTemporaryAccess(repo, reqRepo, NewAuthorizer(repo), nil, outbox, database.NewTxManager(nil)).
		WithBreakGlass(bgRepo, 60)

	lead := Actor{UserID: leadID, OrganizationID: orgID}
	admin := Actor{UserID: adminID, OrganizationID: orgID}

	var firstReq *AccessRequest
	for i, ticket := range []string{"INC-2026-0001", "INC-2026-0002"} {
		req, err := svc.TriggerBreakGlassAccess(ctx, lead, projID, BreakGlassAccessCmd{
			EnvironmentID:    envID,
			ScopeType:        ScopeResource,
			ScopeID:          resID,
			RequestedRole:    RoleViewer,
			DurationMinutes:  30,
			IncidentTicketID: ticket,
			Reason:           "Sev-1 incident emergency production triage and diagnosis",
		})
		if err != nil {
			t.Fatalf("break-glass activation %d failed: %v", i+1, err)
		}
		if i == 0 {
			firstReq = req
		}
	}

	if len(outbox.events) != 2 || outbox.events[0].EventType != "access.break_glass" || outbox.events[0].Payload["severity"] != "CRITICAL" {
		t.Fatalf("expected 2 CRITICAL access.break_glass outbox events, got %+v", outbox.events)
	}

	// 3rd activation within 24h must fail with RATE_LIMITED (429).
	if _, err := svc.TriggerBreakGlassAccess(ctx, lead, projID, BreakGlassAccessCmd{
		EnvironmentID:    envID,
		ScopeType:        ScopeResource,
		ScopeID:          resID,
		RequestedRole:    RoleViewer,
		DurationMinutes:  30,
		IncidentTicketID: "INC-2026-0003",
		Reason:           "Third attempt should be blocked by 24h rate limiter",
	}); !apperror.HasCode(err, apperror.CodeRateLimited) {
		t.Fatalf("expected RATE_LIMITED on 3rd break-glass in 24h, got %v", err)
	}

	// Self-review must fail with SEPARATION_OF_DUTIES (even if requester also had admin role).
	_ = repo.Create(ctx, &RoleBinding{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		SubjectType:    SubjectUser,
		SubjectID:      leadID,
		RoleName:       RoleEnvAdmin,
		ScopeType:      ScopeEnvironment,
		ScopeID:        envID,
	})
	if _, err := svc.SubmitPostIncidentReview(ctx, lead, projID, firstReq.ID, PostIncidentReviewed, "Self review should fail"); !apperror.HasCode(err, apperror.CodeSeparationOfDuties) {
		t.Fatalf("expected SEPARATION_OF_DUTIES for self-review, got %v", err)
	}

	// Admin review succeeds.
	reviewed, err := svc.SubmitPostIncidentReview(ctx, admin, projID, firstReq.ID, PostIncidentFlagged, "Query accessed extra table, escalating to security team")
	if err != nil {
		t.Fatalf("SubmitPostIncidentReview failed: %v", err)
	}
	if reviewed.PostIncidentStatus != PostIncidentFlagged || reviewed.PostIncidentReviewedBy == nil || *reviewed.PostIncidentReviewedBy != adminID {
		t.Fatalf("unexpected reviewed break-glass state: %+v", reviewed)
	}
}

func TestBreakGlassHTTPAndPostgresIntegration(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL break-glass integration test")
	}

	pool, err := database.NewPostgres(dbURL)
	if err != nil {
		t.Fatalf("connect PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)

	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	orgID := uuid.Must(uuid.NewV7())
	bobID := uuid.Must(uuid.NewV7())
	aliceID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	prodEnvID := uuid.Must(uuid.NewV7())
	resID := uuid.Must(uuid.NewV7())

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM resources WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'BreakGlass Org')`, orgID, "bg-org-"+suffix); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	for _, uid := range []uuid.UUID{bobID, aliceID} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, 'OnCall User', 'hash', false)`, uid, orgID, "bg-"+uid.String()+"@example.com"); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO teams (id, organization_id, slug, name) VALUES ($1, $2, 'sre', 'SRE Team')`, teamID, orgID); err != nil {
		t.Fatalf("seed team: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, organization_id, slug, name) VALUES ($1, $2, $3, 'Payments')`, projectID, orgID, "bg-proj-"+suffix); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO environments (id, organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, $3, 'prod', 'Production', 4, true, 1)`, prodEnvID, orgID, projectID); err != nil {
		t.Fatalf("seed env: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resources (id, organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, $5, 'payments-db', 'Payments DB', 'POSTGRES')`, resID, orgID, projectID, prodEnvID, teamID); err != nil {
		t.Fatalf("seed resource: %v", err)
	}
	// Grant Bob SERVICE_LEAD (break_glass allowed) and Alice ENV_ADMIN (post_incident_review allowed).
	if _, err := pool.Exec(ctx, `INSERT INTO role_bindings (organization_id, subject_type, subject_id, role_name, scope_type, scope_id) VALUES ($1, 'USER', $2, 'SERVICE_LEAD', 'ENVIRONMENT', $3), ($1, 'USER', $4, 'ENV_ADMIN', 'ENVIRONMENT', $3)`, orgID, bobID, prodEnvID, aliceID); err != nil {
		t.Fatalf("seed role bindings: %v", err)
	}

	txManager := database.NewTxManager(pool)
	accessRepo := NewPostgresRepository(txManager)
	reqRepo := NewPostgresAccessRequestRepository(txManager)
	auditSvc := audit.NewService(audit.NewPostgresRepository(txManager), txManager)
	svc := NewServiceWithTemporaryAccess(accessRepo, reqRepo, NewAuthorizer(accessRepo), auditSvc, NewPostgresOutboxEnqueuer(txManager), txManager)
	handler := NewHandler(svc)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	bob := Actor{UserID: bobID, OrganizationID: orgID}
	alice := Actor{UserID: aliceID, OrganizationID: orgID}

	// 1. Bob invokes Break-Glass via HTTP POST /break-glass.
	bgPayload, _ := json.Marshal(BreakGlassAccessCmd{
		EnvironmentID:    prodEnvID,
		ScopeType:        ScopeResource,
		ScopeID:          resID,
		RequestedRole:    RoleViewer,
		DurationMinutes:  30,
		IncidentTicketID: "INC-2026-0911",
		Reason:           "Production checkout DB deadlock requiring immediate read-only inspection",
	})
	reqBG := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/access-requests/break-glass", bytes.NewReader(bgPayload))
	reqBG = reqBG.WithContext(WithActor(reqBG.Context(), bob))
	recBG := httptest.NewRecorder()
	mux.ServeHTTP(recBG, reqBG)
	if recBG.Code != http.StatusCreated {
		t.Fatalf("POST /break-glass status = %d, want 201: %s", recBG.Code, recBG.Body.String())
	}
	var bgEnv httputil.Envelope[AccessRequest]
	_ = json.Unmarshal(recBG.Body.Bytes(), &bgEnv)
	if !bgEnv.Data.IsBreakGlass || bgEnv.Data.PostIncidentStatus != PostIncidentPendingReview {
		t.Fatalf("unexpected break-glass response: %+v", bgEnv.Data)
	}

	// 2. Verify CRITICAL outbox event exists.
	var evSeverity string
	if err := pool.QueryRow(ctx, `SELECT payload->>'severity' FROM outbox_events WHERE organization_id = $1 AND event_type = 'access.break_glass'`, orgID).Scan(&evSeverity); err != nil {
		t.Fatalf("query outbox_events: %v", err)
	}
	if evSeverity != "CRITICAL" {
		t.Fatalf("expected CRITICAL severity in outbox_events, got %q", evSeverity)
	}

	// 3. Record an action performed by Bob during the emergency session window.
	if _, err := auditSvc.Record(ctx, audit.RecordCmd{
		OrganizationID: orgID,
		ActorUserID:    &bobID,
		Action:         "secret_ref.resolved",
		TargetType:     audit.TargetTypeResource,
		TargetID:       resID,
		EnvironmentID:  &prodEnvID,
	}); err != nil {
		t.Fatalf("record window audit action: %v", err)
	}

	// 4. Alice inspects Bob's audit window via GET /{reqID}/audit-window.
	reqWin := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID.String()+"/access-requests/"+bgEnv.Data.ID.String()+"/audit-window", nil)
	reqWin = reqWin.WithContext(WithActor(reqWin.Context(), alice))
	recWin := httptest.NewRecorder()
	mux.ServeHTTP(recWin, reqWin)
	if recWin.Code != http.StatusOK {
		t.Fatalf("GET /audit-window status = %d, want 200: %s", recWin.Code, recWin.Body.String())
	}
	var winEnv httputil.Envelope[[]*audit.AuditEntry]
	_ = json.Unmarshal(recWin.Body.Bytes(), &winEnv)
	if len(winEnv.Data) < 2 {
		t.Fatalf("expected >= 2 audit entries in break-glass window, got %d", len(winEnv.Data))
	}

	// 5. Alice signs off post-incident review via POST /{reqID}/post-incident-review.
	revPayload, _ := json.Marshal(PostIncidentReviewCmd{
		Status: PostIncidentReviewed,
		Notes:  "Confirmed read-only diagnostics matched INC-2026-0911 timeline",
	})
	reqRev := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/access-requests/"+bgEnv.Data.ID.String()+"/post-incident-review", bytes.NewReader(revPayload))
	reqRev = reqRev.WithContext(WithActor(reqRev.Context(), alice))
	recRev := httptest.NewRecorder()
	mux.ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusOK {
		t.Fatalf("POST /post-incident-review status = %d, want 200: %s", recRev.Code, recRev.Body.String())
	}
	var revEnv httputil.Envelope[AccessRequest]
	_ = json.Unmarshal(recRev.Body.Bytes(), &revEnv)
	if revEnv.Data.PostIncidentStatus != PostIncidentReviewed {
		t.Fatalf("expected REVIEWED status, got %s", revEnv.Data.PostIncidentStatus)
	}

	// 6. Verify list filter env_id + is_break_glass=true + post_incident_status=REVIEWED.
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID.String()+"/access-requests?env_id="+prodEnvID.String()+"&is_break_glass=true&post_incident_status=REVIEWED", nil)
	reqList = reqList.WithContext(WithActor(reqList.Context(), alice))
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET filtered break-glass requests status = %d", recList.Code)
	}
	var listEnv httputil.Envelope[[]*AccessRequest]
	_ = json.Unmarshal(recList.Body.Bytes(), &listEnv)
	if len(listEnv.Data) != 1 || listEnv.Data[0].ID != bgEnv.Data.ID {
		t.Fatalf("expected 1 filtered reviewed break-glass request, got %+v", listEnv.Data)
	}
}
