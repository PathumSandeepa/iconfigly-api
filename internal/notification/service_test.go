package notification

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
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
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/crypto"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/PathumSandeepa/iconfigly-api/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL notification integration test")
	}
	pool, err := database.NewPostgres(dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func randomTestKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return hex.EncodeToString(b)
}

func TestNotificationServiceAndHandler_RulesAndInboxIntegration(t *testing.T) {
	pool := openTestPool(t)
	ctx := context.Background()

	orgID := uuid.Must(uuid.NewV7())
	adminID := uuid.Must(uuid.NewV7())
	viewerID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})

	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Notif Org')`, orgID, "org-"+orgID.String()); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, 'Admin User', 'hash', true)`, adminID, orgID, "admin-"+adminID.String()+"@example.com"); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, 'Viewer User', 'hash', false)`, viewerID, orgID, "viewer-"+viewerID.String()+"@example.com"); err != nil {
		t.Fatalf("seed viewer: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO teams (id, organization_id, slug, name, description) VALUES ($1, $2, $3, 'Platform', '')`, teamID, orgID, "team-"+teamID.String()); err != nil {
		t.Fatalf("seed team: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO team_members (id, team_id, user_id, team_role) VALUES ($1, $2, $3, 'MEMBER')`, uuid.Must(uuid.NewV7()), teamID, viewerID); err != nil {
		t.Fatalf("seed member: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, organization_id, slug, name, description) VALUES ($1, $2, $3, 'Notif Proj', '')`, projectID, orgID, "proj-"+projectID.String()); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	txManager := database.NewTxManager(pool)
	repo := NewPostgresRepository(txManager)
	cipher, err := crypto.NewEnvelopeCipher(randomTestKey(t))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	svc := NewService(
		repo,
		txManager,
		access.NewAuthorizer(access.NewPostgresRepository(txManager)),
		team.NewPostgresRepository(txManager),
		user.NewPostgresRepository(txManager),
		audit.NewService(audit.NewPostgresRepository(txManager), txManager),
		cipher,
		nil,
		NewHTTPWebhookDispatcher(2*time.Second),
		nil,
	)

	h := NewHandler(svc)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	adminActor := access.Actor{UserID: adminID, OrganizationID: orgID, IsSuperAdmin: true}
	viewerActor := access.Actor{UserID: viewerID, OrganizationID: orgID, IsSuperAdmin: false}

	// Create notification rule via HTTP (admin)
	bodyBytes, _ := json.Marshal(CreateRuleCmd{
		Name:          "Platform High Risk Rule",
		EventTypes:    []string{EventChangeSubmitted},
		Channels:      []ChannelType{ChannelInApp},
		TargetTeamIDs: []uuid.UUID{teamID},
		WebhookURL:    "",
	})
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/notification-rules", bytes.NewReader(bodyBytes))
	reqCreate = reqCreate.WithContext(access.WithActor(reqCreate.Context(), adminActor))
	recCreate := httptest.NewRecorder()
	mux.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating rule, got %d: %s", recCreate.Code, recCreate.Body.String())
	}

	// Enqueue & deliver an event targeting the team
	ev, err := NewOutboxEvent(orgID, &projectID, nil, EventChangeSubmitted, map[string]any{
		"title": "Enable strict TLS",
	})
	if err != nil {
		t.Fatalf("NewOutboxEvent: %v", err)
	}
	if err := repo.EnqueueOutbox(ctx, ev); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}
	for {
		n, err := svc.ProcessPendingOutboxBatch(ctx, time.Now().UTC(), 50)
		if err != nil {
			t.Fatalf("ProcessPendingOutboxBatch: %v", err)
		}
		if n < 50 {
			break
		}
	}

	// Viewer reads unread inbox via HTTP
	reqInbox := httptest.NewRequest(http.MethodGet, "/api/v1/notifications?unread_only=true", nil)
	reqInbox = reqInbox.WithContext(access.WithActor(reqInbox.Context(), viewerActor))
	recInbox := httptest.NewRecorder()
	mux.ServeHTTP(recInbox, reqInbox)
	if recInbox.Code != http.StatusOK {
		t.Fatalf("expected 200 inbox, got %d: %s", recInbox.Code, recInbox.Body.String())
	}

	var inboxEnv struct {
		Data InboxResponse `json:"data"`
	}
	if err := json.Unmarshal(recInbox.Body.Bytes(), &inboxEnv); err != nil {
		t.Fatalf("decode inbox response: %v", err)
	}
	if inboxEnv.Data.UnreadCount != 1 || len(inboxEnv.Data.Items) != 1 {
		t.Fatalf("expected 1 unread notification for viewer, got %+v", inboxEnv.Data)
	}

	// Mark single notification read via HTTP
	notifID := inboxEnv.Data.Items[0].ID.String()
	reqMark := httptest.NewRequest(http.MethodPatch, "/api/v1/notifications/"+notifID+"/read", nil)
	reqMark = reqMark.WithContext(access.WithActor(reqMark.Context(), viewerActor))
	recMark := httptest.NewRecorder()
	mux.ServeHTTP(recMark, reqMark)
	if recMark.Code != http.StatusOK {
		t.Fatalf("expected 200 marking read, got %d: %s", recMark.Code, recMark.Body.String())
	}

	// Verify unread count is now 0
	inboxAfter, err := svc.ListInbox(ctx, viewerActor, true, 50)
	if err != nil {
		t.Fatalf("ListInbox after read: %v", err)
	}
	if inboxAfter.UnreadCount != 0 || len(inboxAfter.Items) != 0 {
		t.Fatalf("expected 0 unread after marking read, got %+v", inboxAfter)
	}
}

func TestSMTPSender_DeliversToMailpitWhenConfigured(t *testing.T) {
	smtpHost := os.Getenv("SMTP_HOST")
	if smtpHost == "" {
		t.Skip("SMTP_HOST not set; skipping Mailpit SMTP delivery test")
	}

	sender := NewSMTPSender(smtpHost, 1025, "no-reply@iconfigly.local")
	ev, err := NewOutboxEvent(uuid.Must(uuid.NewV7()), nil, nil, EventChangeSubmitted, map[string]any{
		"title":      "Mailpit Smoke Test",
		"risk_level": "HIGH",
		"risk_score": 40,
	})
	if err != nil {
		t.Fatalf("NewOutboxEvent: %v", err)
	}
	msg := ComposeEventEmail(ev, []string{"oncall@iconfigly.local"}, renderedEventSummary{
		Severity:          SeverityWarning,
		Title:             "Change Submitted: Mailpit Smoke Test",
		Message:           "Verification of Mailpit SMTP multipart delivery.",
		LinkURL:           "/projects/test/changes/1",
		RiskLevel:         "HIGH",
		RiskScore:         40,
		AffectedTeamNames: []string{"Platform"},
	})

	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("SMTPSender.Send to %s:1025 failed: %v", smtpHost, err)
	}
}

func TestSummarizeEvent_BreakGlassCriticalAlert(t *testing.T) {
	projID := uuid.Must(uuid.NewV7())
	ev, err := NewOutboxEvent(uuid.Must(uuid.NewV7()), &projID, nil, EventAccessBreakGlass, map[string]any{
		"access_request_id":  uuid.Must(uuid.NewV7()).String(),
		"incident_ticket_id": "INC-2026-0911",
		"requested_role":     "VIEWER",
		"severity":           "CRITICAL",
	})
	if err != nil {
		t.Fatalf("NewOutboxEvent: %v", err)
	}

	summary := summarizeEvent(ev)
	if summary.Severity != SeverityCritical {
		t.Fatalf("expected SeverityCritical, got %s", summary.Severity)
	}
	if !strings.Contains(summary.Title, "INC-2026-0911") || !strings.Contains(summary.Message, "INC-2026-0911") {
		t.Fatalf("expected incident ticket in title/message, got title=%q msg=%q", summary.Title, summary.Message)
	}
	if !strings.Contains(summary.LinkURL, "/projects/"+projID.String()+"/access") {
		t.Fatalf("unexpected LinkURL: %q", summary.LinkURL)
	}
	if !isRequesterEmailEvent(EventAccessBreakGlass) {
		t.Fatal("expected EventAccessBreakGlass to trigger email notification")
	}
}
