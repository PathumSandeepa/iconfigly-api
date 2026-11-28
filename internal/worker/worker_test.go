package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/notification"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/crypto"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/PathumSandeepa/iconfigly-api/internal/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type stubOutboxProcessor struct {
	calls atomic.Int32
}

func (s *stubOutboxProcessor) ProcessPendingOutboxBatch(_ context.Context, _ time.Time, _ int) (int, error) {
	s.calls.Add(1)
	return 0, nil
}

type stubLeaseExpirer struct {
	calls atomic.Int32
}

func (s *stubLeaseExpirer) ExpireOverdueLeases(_ context.Context, _ time.Time) (int, error) {
	s.calls.Add(1)
	return 2, nil
}

type captureEmailSender struct {
	mu       sync.Mutex
	messages []notification.EmailMessage
}

func (c *captureEmailSender) Send(_ context.Context, msg notification.EmailMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.messages = append(c.messages, msg)
	return nil
}

func TestOutboxWorker_RunOnceAndStartCancels(t *testing.T) {
	proc := &stubOutboxProcessor{}
	w := NewOutboxWorker(proc, 10*time.Millisecond, 10, nil)

	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce error: %v", err)
	}
	if proc.calls.Load() != 1 {
		t.Fatalf("expected 1 call, got %d", proc.calls.Load())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	w.Start(ctx)

	if proc.calls.Load() < 2 {
		t.Fatalf("expected periodic polling during Start, got %d calls", proc.calls.Load())
	}
}

func TestExpiryWorker_RunOnceAndStartCancels(t *testing.T) {
	exp := &stubLeaseExpirer{}
	w := NewExpiryWorker(exp, 10*time.Millisecond, nil)

	n, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce error: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 expired, got %d", n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	w.Start(ctx)

	if exp.calls.Load() < 2 {
		t.Fatalf("expected periodic sweeping during Start, got %d calls", exp.calls.Load())
	}
}

func openWorkerTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL worker integration test")
	}
	pool, err := database.NewPostgres(dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func randomMasterKeyHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return hex.EncodeToString(b)
}

func TestOutboxWorker_ConcurrentSkipLockedAndDelivery(t *testing.T) {
	pool := openWorkerTestPool(t)
	ctx := context.Background()

	orgID := uuid.Must(uuid.NewV7())
	userID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	orgSlug := "org-" + orgID.String()
	userEmail := "worker-" + userID.String() + "@example.com"

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})

	_, err := pool.Exec(ctx, `
		INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Worker Test Org')
	`, orgID, orgSlug)
	if err != nil {
		t.Fatalf("seed org: %v", err)
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin)
		VALUES ($1, $2, $3, 'OnCall Engineer', 'hash', true)
	`, userID, orgID, userEmail)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO teams (id, organization_id, slug, name, description)
		VALUES ($1, $2, $3, 'Payments Team', 'Owns billing')
	`, teamID, orgID, "team-"+teamID.String())
	if err != nil {
		t.Fatalf("seed team: %v", err)
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO team_members (id, team_id, user_id, team_role)
		VALUES ($1, $2, $3, 'LEAD')
	`, uuid.Must(uuid.NewV7()), teamID, userID)
	if err != nil {
		t.Fatalf("seed team member: %v", err)
	}
	_, err = pool.Exec(ctx, `
		INSERT INTO projects (id, organization_id, slug, name, description)
		VALUES ($1, $2, $3, 'Core Project', '')
	`, projectID, orgID, "proj-"+projectID.String())
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}

	var webhookHits atomic.Int32
	webhookSecret := []byte("whsec_test_concurrent")
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get(notification.HeaderWebhookTimestamp)
		sig := r.Header.Get(notification.HeaderWebhookSignature)
		if !notification.VerifyWebhookSignature(webhookSecret, ts, body, sig) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	cipher, err := crypto.NewEnvelopeCipher(randomMasterKeyHex(t))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	encSecret, err := cipher.Encrypt(webhookSecret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	txManager := database.NewTxManager(pool)
	notifRepo := notification.NewPostgresRepository(txManager)
	emailCap := &captureEmailSender{}

	svc := notification.NewService(
		notifRepo,
		txManager,
		access.NewAuthorizer(access.NewPostgresRepository(txManager)),
		team.NewPostgresRepository(txManager),
		user.NewPostgresRepository(txManager),
		audit.NewService(audit.NewPostgresRepository(txManager), txManager),
		cipher,
		emailCap,
		notification.NewHTTPWebhookDispatcher(2*time.Second),
		slog.Default(),
	)

	rule, err := notification.NewNotificationRule(orgID, projectID, notification.CreateRuleCmd{
		Name:          "Change Submitted Alerts",
		EventTypes:    []string{notification.EventChangeSubmitted},
		Channels:      []notification.ChannelType{notification.ChannelInApp, notification.ChannelEmail, notification.ChannelWebhook},
		TargetTeamIDs: []uuid.UUID{teamID},
		WebhookURL:    webhookSrv.URL,
	}, encSecret)
	if err != nil {
		t.Fatalf("NewNotificationRule: %v", err)
	}
	if err := notifRepo.CreateRule(ctx, rule); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}

	const totalEvents = 6
	for i := 0; i < totalEvents; i++ {
		ev, err := notification.NewOutboxEvent(orgID, &projectID, nil, notification.EventChangeSubmitted, map[string]any{
			"change_request_id": uuid.Must(uuid.NewV7()).String(),
			"title":             "Update Stripe Timeout",
			"risk_level":        "HIGH",
			"risk_score":        45,
			"impact_snapshot": map[string]any{
				"risk_level": "HIGH",
				"risk_score": 45,
				"affected_teams": []map[string]any{
					{"team_id": teamID.String(), "team_name": "Payments Team"},
				},
			},
		})
		if err != nil {
			t.Fatalf("NewOutboxEvent: %v", err)
		}
		if err := notifRepo.EnqueueOutbox(ctx, ev); err != nil {
			t.Fatalf("EnqueueOutbox: %v", err)
		}
	}

	worker1 := NewOutboxWorker(svc, 50*time.Millisecond, 2, nil)
	worker2 := NewOutboxWorker(svc, 50*time.Millisecond, 2, nil)

	var wg sync.WaitGroup
	for _, w := range []*OutboxWorker{worker1, worker2} {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n, err := w.RunOnce(ctx)
				if err != nil {
					t.Errorf("worker RunOnce failed: %v", err)
					return
				}
				if n == 0 {
					return
				}
			}
		}()
	}
	wg.Wait()

	if got := webhookHits.Load(); got != totalEvents {
		t.Fatalf("expected exactly %d signed webhook deliveries under SKIP LOCKED concurrency, got %d", totalEvents, got)
	}

	unread, err := notifRepo.CountUnreadUserNotifications(ctx, orgID, userID)
	if err != nil {
		t.Fatalf("CountUnreadUserNotifications: %v", err)
	}
	if unread != totalEvents {
		t.Fatalf("expected %d unread in-app notifications, got %d", totalEvents, unread)
	}

	emailCap.mu.Lock()
	emailCount := 0
	for _, msg := range emailCap.messages {
		for _, to := range msg.To {
			if to == userEmail {
				emailCount++
				break
			}
		}
	}
	emailCap.mu.Unlock()
	if emailCount != totalEvents {
		t.Fatalf("expected %d emails dispatched to %s, got %d", totalEvents, userEmail, emailCount)
	}
}

func TestOutboxWorker_ExponentialBackoffAndDeadLetter(t *testing.T) {
	pool := openWorkerTestPool(t)
	ctx := context.Background()

	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})

	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Retry Org')`, orgID, "org-"+orgID.String()); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, organization_id, slug, name, description) VALUES ($1, $2, $3, 'Retry Proj', '')`, projectID, orgID, "proj-"+projectID.String()); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failingSrv.Close()

	txManager := database.NewTxManager(pool)
	notifRepo := notification.NewPostgresRepository(txManager)
	svc := notification.NewService(
		notifRepo,
		txManager,
		access.NewAuthorizer(access.NewPostgresRepository(txManager)),
		team.NewPostgresRepository(txManager),
		user.NewPostgresRepository(txManager),
		nil,
		nil,
		nil,
		notification.NewHTTPWebhookDispatcher(2*time.Second),
		slog.Default(),
	)

	rule, err := notification.NewNotificationRule(orgID, projectID, notification.CreateRuleCmd{
		Name:       "Failing Webhook",
		EventTypes: []string{notification.EventChangeApplied},
		Channels:   []notification.ChannelType{notification.ChannelWebhook},
		WebhookURL: failingSrv.URL,
	}, nil)
	if err != nil {
		t.Fatalf("NewNotificationRule: %v", err)
	}
	if err := notifRepo.CreateRule(ctx, rule); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}

	ev, _ := notification.NewOutboxEvent(orgID, &projectID, nil, notification.EventChangeApplied, map[string]any{"title": "Retry Test"})
	ev.MaxAttempts = 3
	if err := notifRepo.EnqueueOutbox(ctx, ev); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}

	now := time.Now().UTC()
	if _, err := svc.ProcessPendingOutboxBatch(ctx, now, 10); err != nil {
		t.Fatalf("attempt 1 failed: %v", err)
	}

	var status string
	var attempts int
	var nextAt time.Time
	var lastErr string
	if err := pool.QueryRow(ctx, `SELECT status, attempts, next_attempt_at, last_error FROM outbox_events WHERE id = $1`, ev.ID).Scan(&status, &attempts, &nextAt, &lastErr); err != nil {
		t.Fatalf("query event after attempt 1: %v", err)
	}
	if status != "PENDING" || attempts != 1 || nextAt.Sub(now) < 4*time.Second || lastErr == "" {
		t.Fatalf("unexpected retry state after attempt 1: status=%s attempts=%d delta=%s err=%q", status, attempts, nextAt.Sub(now), lastErr)
	}

	// Attempt 2 at nextAt
	if _, err := svc.ProcessPendingOutboxBatch(ctx, nextAt.Add(time.Millisecond), 10); err != nil {
		t.Fatalf("attempt 2 failed: %v", err)
	}
	var nextAt2 time.Time
	if err := pool.QueryRow(ctx, `SELECT status, attempts, next_attempt_at FROM outbox_events WHERE id = $1`, ev.ID).Scan(&status, &attempts, &nextAt2); err != nil {
		t.Fatalf("query event after attempt 2: %v", err)
	}
	if status != "PENDING" || attempts != 2 || nextAt2.Sub(nextAt) < 9*time.Second {
		t.Fatalf("unexpected exponential backoff after attempt 2: status=%s attempts=%d delta=%s", status, attempts, nextAt2.Sub(nextAt))
	}

	// Attempt 3 hits max_attempts=3 -> DEAD_LETTER
	if _, err := svc.ProcessPendingOutboxBatch(ctx, nextAt2.Add(time.Millisecond), 10); err != nil {
		t.Fatalf("attempt 3 failed: %v", err)
	}
	var processedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT status, attempts, processed_at FROM outbox_events WHERE id = $1`, ev.ID).Scan(&status, &attempts, &processedAt); err != nil {
		t.Fatalf("query event after attempt 3: %v", err)
	}
	if status != "DEAD_LETTER" || attempts != 3 || processedAt == nil {
		t.Fatalf("expected DEAD_LETTER after max attempts, got status=%s attempts=%d processedAt=%v", status, attempts, processedAt)
	}
}

func TestExpiryWorker_ExpiresOverdueLeases(t *testing.T) {
	pool := openWorkerTestPool(t)
	ctx := context.Background()

	orgID := uuid.Must(uuid.NewV7())
	userID := uuid.Must(uuid.NewV7())
	reviewerID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	envID := uuid.Must(uuid.NewV7())
	bindingID := uuid.Must(uuid.NewV7())
	reqID := uuid.Must(uuid.NewV7())

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id = $1`, orgID)
	})

	if _, err := pool.Exec(ctx, `INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Expiry Org')`, orgID, "org-"+orgID.String()); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	for _, uid := range []uuid.UUID{userID, reviewerID} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, 'User', 'hash', false)`, uid, orgID, "exp-"+uid.String()+"@example.com"); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, organization_id, slug, name, description) VALUES ($1, $2, $3, 'Expiry Proj', '')`, projectID, orgID, "proj-"+projectID.String()); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO environments (id, organization_id, project_id, slug, name, tier_order, is_production, required_approvals) VALUES ($1, $2, $3, 'prod', 'Production', 1, true, 1)`, envID, orgID, projectID); err != nil {
		t.Fatalf("seed env: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO role_bindings (id, organization_id, subject_type, subject_id, role_name, scope_type, scope_id, granted_by, expires_at)
		VALUES ($1, $2, 'USER', $3, 'DEVELOPER', 'ENVIRONMENT', $4, $5, NOW() - INTERVAL '5 minutes')
	`, bindingID, orgID, userID, envID, reviewerID); err != nil {
		t.Fatalf("seed role_binding: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO access_requests (
			id, organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason,
			status, reviewed_by, review_comment, reviewed_at, expires_at, role_binding_id
		) VALUES (
			$1, $2, $3, $4, $5,
			'ENVIRONMENT', $4, 'DEVELOPER', 30, 'Incident investigation',
			'ACTIVE', $6, 'approved', NOW() - INTERVAL '35 minutes', NOW() - INTERVAL '5 minutes', $7
		)
	`, reqID, orgID, projectID, envID, userID, reviewerID, bindingID); err != nil {
		t.Fatalf("seed access_request: %v", err)
	}

	txManager := database.NewTxManager(pool)
	accessRepo := access.NewPostgresRepository(txManager)
	reqRepo := access.NewPostgresAccessRequestRepository(txManager)
	outbox := access.NewPostgresOutboxEnqueuer(txManager)
	accessSvc := access.NewServiceWithTemporaryAccess(
		accessRepo,
		reqRepo,
		access.NewAuthorizer(accessRepo),
		audit.NewService(audit.NewPostgresRepository(txManager), txManager),
		outbox,
		txManager,
	)

	w := NewExpiryWorker(accessSvc, time.Minute, nil)
	expiredCount, err := w.RunOnce(ctx)
	if err != nil {
		t.Fatalf("ExpiryWorker RunOnce failed: %v", err)
	}
	if expiredCount < 1 {
		t.Fatalf("expected at least 1 expired lease, got %d", expiredCount)
	}

	var reqStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM access_requests WHERE id = $1`, reqID).Scan(&reqStatus); err != nil {
		t.Fatalf("query access_request: %v", err)
	}
	if reqStatus != "EXPIRED" {
		t.Fatalf("expected access_request status EXPIRED, got %s", reqStatus)
	}

	var bindingCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM role_bindings WHERE id = $1`, bindingID).Scan(&bindingCount); err != nil {
		t.Fatalf("query role_bindings: %v", err)
	}
	if bindingCount != 0 {
		t.Fatalf("expected expired role_binding to be deleted, found %d", bindingCount)
	}

	var outboxCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM outbox_events WHERE organization_id = $1 AND event_type = 'access.expired'`, orgID).Scan(&outboxCount); err != nil {
		t.Fatalf("query outbox_events: %v", err)
	}
	if outboxCount != 1 {
		t.Fatalf("expected 1 access.expired outbox event, got %d", outboxCount)
	}
}
