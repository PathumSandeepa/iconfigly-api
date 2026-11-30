package database

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPhase3MigrationsTablesColumnsAndIndexesExist(t *testing.T) {
	pool := openPhase2TestPool(t)
	ctx := context.Background()

	var tableExists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'public' AND table_name = 'secret_leases'
		)
	`).Scan(&tableExists); err != nil {
		t.Fatalf("check table secret_leases: %v", err)
	}
	if !tableExists {
		t.Fatal("expected table secret_leases to exist after migration 000016")
	}

	expectedColumns := map[string][]string{
		"secret_refs": {
			"engine_type",
			"dynamic_role_name",
			"max_lease_ttl_seconds",
		},
		"secret_leases": {
			"id",
			"organization_id",
			"project_id",
			"environment_id",
			"access_request_id",
			"secret_ref_id",
			"user_id",
			"provider_type",
			"openbao_lease_id",
			"ephemeral_username",
			"lease_ttl_seconds",
			"status",
			"revocation_attempts",
			"last_error",
			"issued_at",
			"expires_at",
			"revoked_at",
		},
		"access_requests": {
			"is_break_glass",
			"incident_ticket_id",
			"post_incident_status",
			"post_incident_notes",
			"post_incident_reviewed_by",
			"post_incident_reviewed_at",
		},
	}

	for table, cols := range expectedColumns {
		for _, col := range cols {
			var exists bool
			err := pool.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM information_schema.columns
					WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
				)
			`, table, col).Scan(&exists)
			if err != nil {
				t.Fatalf("check column %s.%s: %v", table, col, err)
			}
			if !exists {
				t.Fatalf("expected column %s.%s to exist after Phase 3 migrations", table, col)
			}
		}
	}

	// Zero-leakage schema invariant: secret_leases must never store dynamic passwords.
	var passwordColExists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'secret_leases'
			  AND column_name IN ('password', 'ephemeral_password', 'secret_value')
		)
	`).Scan(&passwordColExists); err != nil {
		t.Fatalf("check password column absence on secret_leases: %v", err)
	}
	if passwordColExists {
		t.Fatal("secret_leases must never contain a password or secret_value column")
	}

	expectedIndexes := []string{
		"idx_secret_leases_active_expiry",
		"idx_secret_leases_access_req",
		"idx_access_requests_pending_post_mortem",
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
			t.Fatalf("expected index %s to exist after Phase 3 migrations", indexName)
		}
	}
}

func TestPhase3MigrationsConstraints(t *testing.T) {
	pool := openPhase2TestPool(t)
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })

	f := seedPhase2Fixture(t, ctx, tx)

	// 1. secret_refs defaults & Phase 3 constraints
	var kvRefID uuid.UUID
	var engineType, dynamicRole string
	var maxLeaseTTL int
	if err := tx.QueryRow(ctx, `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, provider_type, secret_uri)
		VALUES ($1, $2, $3, $4, 'DB_PASSWORD', 'OPENBAO', 'openbao://secret/uat/payments-db#password')
		RETURNING id, engine_type, dynamic_role_name, max_lease_ttl_seconds
	`, f.orgID, f.projectID, f.envID, f.resID).Scan(&kvRefID, &engineType, &dynamicRole, &maxLeaseTTL); err != nil {
		t.Fatalf("insert default KV_V2 secret_ref: %v", err)
	}
	if engineType != "KV_V2" || dynamicRole != "" || maxLeaseTTL != 86400 {
		t.Fatalf("unexpected secret_ref defaults: engine=%s role=%q maxTTL=%d", engineType, dynamicRole, maxLeaseTTL)
	}

	var dynRefID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO secret_refs (
			organization_id, project_id, environment_id, resource_id, ref_key,
			provider_type, secret_uri, engine_type, dynamic_role_name, max_lease_ttl_seconds
		) VALUES (
			$1, $2, $3, $4, 'DYNAMIC_READONLY',
			'OPENBAO', 'openbao://database/creds/payments-db-readonly', 'DATABASE_DYNAMIC', 'payments-db-readonly', 3600
		)
		RETURNING id
	`, f.orgID, f.projectID, f.envID, f.resID).Scan(&dynRefID); err != nil {
		t.Fatalf("insert DATABASE_DYNAMIC secret_ref: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, secret_uri, engine_type)
		VALUES ($1, $2, $3, $4, 'BAD_ENGINE', 'openbao://secret/uat/x#y', 'TRANSIT')
	`, f.orgID, f.projectID, f.envID, f.resID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, secret_uri, max_lease_ttl_seconds)
		VALUES ($1, $2, $3, $4, 'TTL_TOO_LOW', 'openbao://secret/uat/x#y', 299)
	`, f.orgID, f.projectID, f.envID, f.resID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_refs (organization_id, project_id, environment_id, resource_id, ref_key, secret_uri, max_lease_ttl_seconds)
		VALUES ($1, $2, $3, $4, 'TTL_TOO_HIGH', 'openbao://secret/uat/x#y', 86401)
	`, f.orgID, f.projectID, f.envID, f.resID)

	// 2. access_requests break-glass & post-incident review constraints
	var stdReqID uuid.UUID
	var isBreakGlass bool
	var ticketID, postStatus string
	if err := tx.QueryRow(ctx, `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason
		) VALUES ($1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 60, 'Inspect database metrics in UAT')
		RETURNING id, is_break_glass, incident_ticket_id, post_incident_status
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID).Scan(&stdReqID, &isBreakGlass, &ticketID, &postStatus); err != nil {
		t.Fatalf("insert standard access_request: %v", err)
	}
	if isBreakGlass || ticketID != "" || postStatus != "NOT_REQUIRED" {
		t.Fatalf("unexpected access_request defaults: isBreakGlass=%v ticket=%q postStatus=%s", isBreakGlass, ticketID, postStatus)
	}

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason,
			is_break_glass, incident_ticket_id, post_incident_status
		) VALUES ($1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 30, 'Emergency prod outage fix', TRUE, '   ', 'PENDING_REVIEW')
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason,
			is_break_glass, incident_ticket_id, post_incident_status
		) VALUES ($1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 30, 'Emergency prod outage fix', TRUE, 'INC', 'PENDING_REVIEW')
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason,
			post_incident_status
		) VALUES ($1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 30, 'Invalid review status', 'APPROVED')
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID)

	var bgReqID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO access_requests (
			organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason,
			status, is_break_glass, incident_ticket_id, post_incident_status
		) VALUES (
			$1, $2, $3, $4, 'RESOURCE', $5, 'VIEWER', 45, 'Investigating Sev-1 payment checkout failure',
			'ACTIVE', TRUE, 'INC-2026-0419', 'PENDING_REVIEW'
		) RETURNING id
	`, f.orgID, f.projectID, f.envID, f.userID, f.resID).Scan(&bgReqID); err != nil {
		t.Fatalf("insert break-glass access_request: %v", err)
	}

	var reviewerID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO users (organization_id, email, full_name, password_hash)
		VALUES ($1, $2, 'Reviewer Admin', 'hash') RETURNING id
	`, f.orgID, "reviewer-"+uuid.NewString()[:8]+"@example.com").Scan(&reviewerID); err != nil {
		t.Fatalf("seed reviewer user: %v", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE access_requests
		SET post_incident_status = 'REVIEWED',
		    post_incident_notes = 'Verified all queries were read-only incident diagnostics',
		    post_incident_reviewed_by = $2,
		    post_incident_reviewed_at = NOW()
		WHERE id = $1
	`, bgReqID, reviewerID); err != nil {
		t.Fatalf("update break-glass post-incident review: %v", err)
	}

	// 3. secret_leases constraints, uniqueness, and FK delete behaviors
	expiresAt := time.Now().UTC().Add(45 * time.Minute)
	var leaseID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO secret_leases (
			organization_id, project_id, environment_id, access_request_id, secret_ref_id, user_id,
			provider_type, openbao_lease_id, ephemeral_username, lease_ttl_seconds, expires_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			'OPENBAO', 'database/creds/payments-db-readonly/7f9a2c11', 'v-token-payments-r-x82k', 2700, $7
		) RETURNING id
	`, f.orgID, f.projectID, f.envID, stdReqID, dynRefID, f.userID, expiresAt).Scan(&leaseID); err != nil {
		t.Fatalf("insert secret_lease: %v", err)
	}

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO secret_leases (
			organization_id, project_id, environment_id, access_request_id, secret_ref_id, user_id,
			provider_type, openbao_lease_id, ephemeral_username, lease_ttl_seconds, expires_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			'OPENBAO', 'database/creds/payments-db-readonly/7f9a2c11', 'v-token-payments-r-dup', 2700, $7
		)
	`, f.orgID, f.projectID, f.envID, stdReqID, dynRefID, f.userID, expiresAt)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_leases (
			organization_id, project_id, environment_id, secret_ref_id, user_id,
			provider_type, openbao_lease_id, ephemeral_username, lease_ttl_seconds, expires_at
		) VALUES (
			$1, $2, $3, $4, $5,
			'AWS_SM', 'database/creds/payments-db-readonly/bad-prov', 'v-token-bad-prov', 1800, $6
		)
	`, f.orgID, f.projectID, f.envID, dynRefID, f.userID, expiresAt)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_leases (
			organization_id, project_id, environment_id, secret_ref_id, user_id,
			provider_type, openbao_lease_id, ephemeral_username, lease_ttl_seconds, status, expires_at
		) VALUES (
			$1, $2, $3, $4, $5,
			'OPENBAO', 'database/creds/payments-db-readonly/bad-stat', 'v-token-bad-stat', 1800, 'PENDING', $6
		)
	`, f.orgID, f.projectID, f.envID, dynRefID, f.userID, expiresAt)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO secret_leases (
			organization_id, project_id, environment_id, secret_ref_id, user_id,
			provider_type, openbao_lease_id, ephemeral_username, lease_ttl_seconds, expires_at
		) VALUES (
			$1, $2, $3, $4, $5,
			'OPENBAO', 'database/creds/payments-db-readonly/bad-ttl', 'v-token-bad-ttl', 0, $6
		)
	`, f.orgID, f.projectID, f.envID, dynRefID, f.userID, expiresAt)

	// Deleting secret_ref referenced by secret_leases must fail (ON DELETE RESTRICT).
	assertExecFailsSQLState(t, ctx, tx, "23001", `DELETE FROM secret_refs WHERE id = $1`, dynRefID)

	// Deleting access_request must set secret_leases.access_request_id to NULL (ON DELETE SET NULL).
	if _, err := tx.Exec(ctx, `DELETE FROM access_requests WHERE id = $1`, stdReqID); err != nil {
		t.Fatalf("delete access_request: %v", err)
	}
	var linkedReqID *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT access_request_id FROM secret_leases WHERE id = $1`, leaseID).Scan(&linkedReqID); err != nil {
		t.Fatalf("query secret_lease after access_request delete: %v", err)
	}
	if linkedReqID != nil {
		t.Fatalf("expected secret_leases.access_request_id to be NULL after deleting access_request, got %v", *linkedReqID)
	}
}
