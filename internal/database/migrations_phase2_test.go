package database

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openPhase2TestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not set; skipping PostgreSQL migration integration test")
	}

	pool, err := NewPostgres(databaseURL)
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	t.Cleanup(pool.Close)

	return pool
}

func TestPhase2MigrationsTablesAndIndexesExist(t *testing.T) {
	pool := openPhase2TestPool(t)
	ctx := context.Background()

	expectedTables := []string{
		"config_items",
		"config_versions",
		"secret_refs",
		"change_requests",
		"approvals",
		"access_requests",
		"notification_rules",
		"notifications",
		"outbox_events",
	}

	for _, table := range expectedTables {
		var exists bool
		err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = $1
			)
		`, table).Scan(&exists)
		if err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if !exists {
			t.Fatalf("expected table %s to exist after migrations 000010-000015", table)
		}
	}

	expectedIndexes := []string{
		"idx_config_items_service_env",
		"idx_config_versions_item_ver",
		"idx_secret_refs_resource_env",
		"idx_secret_refs_service_env",
		"idx_change_requests_proj_status",
		"idx_change_requests_target",
		"idx_approvals_change_id",
		"idx_access_requests_proj_status",
		"idx_access_requests_active_expiry",
		"idx_notification_rules_proj_enabled",
		"idx_notifications_user_unread",
		"idx_notifications_user_all",
		"idx_outbox_pending_poll",
	}

	for _, indexName := range expectedIndexes {
		var exists bool
		err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_indexes
				WHERE schemaname = 'public' AND indexname = $1
			)
		`, indexName).Scan(&exists)
		if err != nil {
			t.Fatalf("check index %s: %v", indexName, err)
		}
		if !exists {
			t.Fatalf("expected index %s to exist after migrations 000010-000015", indexName)
		}
	}
}

type phase2Fixture struct {
	orgID     uuid.UUID
	userID    uuid.UUID
	teamID    uuid.UUID
	projectID uuid.UUID
	envID     uuid.UUID
	serviceID uuid.UUID
	resID     uuid.UUID
}

func seedPhase2Fixture(t *testing.T, ctx context.Context, tx pgx.Tx) phase2Fixture {
	t.Helper()

	var f phase2Fixture
	suffix := uuid.NewString()[:8]

	if err := tx.QueryRow(ctx,
		`INSERT INTO organizations (slug, name) VALUES ($1, $2) RETURNING id`,
		"org-"+suffix, "Test Org "+suffix,
	).Scan(&f.orgID); err != nil {
		t.Fatalf("seed organization: %v", err)
	}

	if err := tx.QueryRow(ctx,
		`INSERT INTO users (organization_id, email, full_name, password_hash) VALUES ($1, $2, $3, $4) RETURNING id`,
		f.orgID, "user-"+suffix+"@example.com", "Test User", "hash",
	).Scan(&f.userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	if err := tx.QueryRow(ctx,
		`INSERT INTO teams (organization_id, slug, name) VALUES ($1, $2, $3) RETURNING id`,
		f.orgID, "team-"+suffix, "Test Team",
	).Scan(&f.teamID); err != nil {
		t.Fatalf("seed team: %v", err)
	}

	if err := tx.QueryRow(ctx,
		`INSERT INTO projects (organization_id, slug, name) VALUES ($1, $2, $3) RETURNING id`,
		f.orgID, "proj-"+suffix, "Test Project",
	).Scan(&f.projectID); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	if err := tx.QueryRow(ctx,
		`INSERT INTO environments (organization_id, project_id, slug, name) VALUES ($1, $2, $3, $4) RETURNING id`,
		f.orgID, f.projectID, "uat", "UAT",
	).Scan(&f.envID); err != nil {
		t.Fatalf("seed environment: %v", err)
	}

	if err := tx.QueryRow(ctx,
		`INSERT INTO services (organization_id, project_id, owner_team_id, slug, name) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		f.orgID, f.projectID, f.teamID, "pay-svc", "Payment Service",
	).Scan(&f.serviceID); err != nil {
		t.Fatalf("seed service: %v", err)
	}

	if err := tx.QueryRow(ctx,
		`INSERT INTO resources (organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type)
		 VALUES ($1, $2, $3, $4, $5, $6, 'POSTGRES') RETURNING id`,
		f.orgID, f.projectID, f.envID, f.teamID, "pay-db", "Payments DB",
	).Scan(&f.resID); err != nil {
		t.Fatalf("seed resource: %v", err)
	}

	return f
}

func assertExecFailsSQLState(t *testing.T, ctx context.Context, tx pgx.Tx, wantCode string, query string, args ...any) {
	t.Helper()

	if _, err := tx.Exec(ctx, "SAVEPOINT sp_constraint"); err != nil {
		t.Fatalf("create savepoint: %v", err)
	}

	_, execErr := tx.Exec(ctx, query, args...)

	if _, rbErr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT sp_constraint"); rbErr != nil {
		t.Fatalf("rollback to savepoint: %v", rbErr)
	}
	if _, relErr := tx.Exec(ctx, "RELEASE SAVEPOINT sp_constraint"); relErr != nil {
		t.Fatalf("release savepoint: %v", relErr)
	}

	if execErr == nil {
		t.Fatalf("expected SQL error %s, but query succeeded", wantCode)
	}
	var pgErr *pgconn.PgError
	if !errors.As(execErr, &pgErr) || pgErr.Code != wantCode {
		t.Fatalf("expected SQLSTATE %s, got %v", wantCode, execErr)
	}
}

func TestPhase2MigrationsConstraints(t *testing.T) {
	pool := openPhase2TestPool(t)
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })

	f := seedPhase2Fixture(t, ctx, tx)

	// 1. config_items & config_versions
	var configItemID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO config_items (organization_id, project_id, environment_id, service_id, config_key, value_type)
		VALUES ($1, $2, $3, $4, 'LOG_LEVEL', 'STRING') RETURNING id
	`, f.orgID, f.projectID, f.envID, f.serviceID).Scan(&configItemID); err != nil {
		t.Fatalf("insert config_item: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO config_items (organization_id, project_id, environment_id, service_id, config_key, value_type)
		VALUES ($1, $2, $3, $4, 'BAD_TYPE', 'YAML')
	`, f.orgID, f.projectID, f.envID, f.serviceID)

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO config_items (organization_id, project_id, environment_id, service_id, config_key, value_type)
		VALUES ($1, $2, $3, $4, 'LOG_LEVEL', 'STRING')
	`, f.orgID, f.projectID, f.envID, f.serviceID)

	// 2. secret_refs (target check + UNIQUE NULLS NOT DISTINCT)
	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, ref_key, secret_uri)
		VALUES ($1, $2, $3, 'ORPHAN_KEY', 'openbao://secret/uat/orphan#val')
	`, f.orgID, f.projectID, f.envID)

	if _, err := tx.Exec(ctx, `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, service_id, ref_key, secret_uri)
		VALUES ($1, $2, $3, $4, 'API_KEY', 'openbao://secret/uat/pay-svc#api_key')
	`, f.orgID, f.projectID, f.envID, f.serviceID); err != nil {
		t.Fatalf("insert service secret_ref: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, service_id, ref_key, secret_uri)
		VALUES ($1, $2, $3, $4, 'API_KEY', 'openbao://secret/uat/pay-svc#api_key')
	`, f.orgID, f.projectID, f.envID, f.serviceID)

	// 3. change_requests, approvals & config_versions FK
	var changeID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO change_requests (
			organization_id, project_id, environment_id, target_type, target_id,
			title, reason, status, risk_level, risk_score, proposed_changes, required_approvals,
			requested_by, idempotency_key
		) VALUES ($1, $2, $3, 'SERVICE_CONFIG', $4, 'Set log level', 'Debug issue', 'PENDING_APPROVAL', 'LOW', 15, '{}'::jsonb, 1, $5, 'idem-key-1234')
		RETURNING id
	`, f.orgID, f.projectID, f.envID, f.serviceID, f.userID).Scan(&changeID); err != nil {
		t.Fatalf("insert change_request: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO change_requests (
			organization_id, project_id, environment_id, target_type, target_id,
			title, reason, proposed_changes, requested_by, idempotency_key
		) VALUES ($1, $2, $3, 'SERVICE_CONFIG', $4, 'Dup', 'Retry', '{}'::jsonb, $5, 'idem-key-1234')
	`, f.orgID, f.projectID, f.envID, f.serviceID, f.userID)

	if _, err := tx.Exec(ctx, `
		INSERT INTO config_versions (organization_id, config_item_id, version_number, config_value, change_request_id, created_by, reason)
		VALUES ($1, $2, 1, 'info', $3, $4, 'initial')
	`, f.orgID, configItemID, changeID, f.userID); err != nil {
		t.Fatalf("insert config_version with change_request_id: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23503", `
		INSERT INTO config_versions (organization_id, config_item_id, version_number, config_value, change_request_id)
		VALUES ($1, $2, 2, 'debug', $3)
	`, f.orgID, configItemID, uuid.New())

	if _, err := tx.Exec(ctx, `
		INSERT INTO approvals (organization_id, change_request_id, approver_user_id, approver_role, decision, comment)
		VALUES ($1, $2, $3, 'SERVICE_LEAD', 'APPROVED', 'Looks good')
	`, f.orgID, changeID, f.userID); err != nil {
		t.Fatalf("insert approval: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO approvals (organization_id, change_request_id, approver_user_id, approver_role, decision)
		VALUES ($1, $2, $3, 'SERVICE_LEAD', 'REJECTED')
	`, f.orgID, changeID, f.userID)

	// 4. access_requests
	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason
		) VALUES ($1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 10, 'Too short duration')
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID)

	if _, err := tx.Exec(ctx, `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason
		) VALUES ($1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 60, 'Investigate slow query in UAT')
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID); err != nil {
		t.Fatalf("insert access_request: %v", err)
	}

	// 5. notification_rules, notifications & outbox_events
	if _, err := tx.Exec(ctx, `
		INSERT INTO notification_rules (
			organization_id, project_id, name, event_types, environment_id, channels,
			target_team_ids, webhook_url, webhook_secret_encrypted
		) VALUES ($1, $2, 'UAT Alerts', ARRAY['change.applied'], $3, ARRAY['IN_APP', 'WEBHOOK'], ARRAY[$4]::uuid[], 'https://example.com/hook', $5)
	`, f.orgID, f.projectID, f.envID, f.teamID, []byte("encrypted-secret")); err != nil {
		t.Fatalf("insert notification_rule: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO notifications (organization_id, recipient_user_id, event_type, severity, title, message)
		VALUES ($1, $2, 'change.applied', 'URGENT', 'Title', 'Body')
	`, f.orgID, f.userID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO outbox_events (organization_id, event_type, payload, status)
		VALUES ($1, 'change.applied', '{}'::jsonb, 'UNKNOWN')
	`, f.orgID)

	if _, err := tx.Exec(ctx, `
		INSERT INTO outbox_events (organization_id, project_id, environment_id, event_type, payload)
		VALUES ($1, $2, $3, 'change.applied', '{"change_id":"123"}'::jsonb)
	`, f.orgID, f.projectID, f.envID); err != nil {
		t.Fatalf("insert outbox_event: %v", err)
	}
}
