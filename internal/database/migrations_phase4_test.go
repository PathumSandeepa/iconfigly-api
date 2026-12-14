package database

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestPhase4MigrationsTablesColumnsAndIndexesExist(t *testing.T) {
	pool := openPhase2TestPool(t)
	ctx := context.Background()

	expectedColumns := map[string][]string{
		"instance_heartbeats": {
			"id",
			"organization_id",
			"project_id",
			"environment_id",
			"service_id",
			"instance_id",
			"hostname",
			"client_type",
			"client_version",
			"deployment_version",
			"active_config_version",
			"active_resource_versions",
			"active_secret_versions",
			"bundle_checksum",
			"drift_status",
			"drift_reasons",
			"started_at",
			"last_seen_at",
			"deregistered_at",
		},
		"service_rollouts": {
			"id",
			"organization_id",
			"project_id",
			"environment_id",
			"change_request_id",
			"service_id",
			"expected_config_version",
			"expected_resource_versions",
			"expected_secret_versions",
			"total_instances",
			"updated_instances",
			"drifted_instances",
			"stale_instances",
			"status",
			"started_at",
			"completed_at",
			"stalled_alerted_at",
			"updated_at",
		},
	}

	for table, cols := range expectedColumns {
		var tableExists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.tables
				WHERE table_schema = 'public' AND table_name = $1
			)
		`, table).Scan(&tableExists); err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if !tableExists {
			t.Fatalf("expected table %s to exist after Phase 4 migrations", table)
		}

		for _, col := range cols {
			var colExists bool
			if err := pool.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM information_schema.columns
					WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
				)
			`, table, col).Scan(&colExists); err != nil {
				t.Fatalf("check column %s.%s: %v", table, col, err)
			}
			if !colExists {
				t.Fatalf("expected column %s.%s to exist after Phase 4 migrations", table, col)
			}
		}
	}

	expectedIndexes := map[string]string{
		"idx_heartbeats_service_env_active": "WHERE (drift_status <> 'DEREGISTERED'::text)",
		"idx_heartbeats_stale_sweep":        "WHERE (drift_status = ANY (ARRAY['IN_SYNC'::text, 'DRIFTED'::text]))",
		"idx_service_rollouts_in_progress":  "WHERE (status = 'IN_PROGRESS'::text)",
	}

	for indexName, expectedPredicate := range expectedIndexes {
		var indexDef string
		if err := pool.QueryRow(ctx, `
			SELECT COALESCE(indexdef, '')
			FROM pg_indexes
			WHERE schemaname = 'public' AND indexname = $1
		`, indexName).Scan(&indexDef); err != nil {
			t.Fatalf("check index %s: %v", indexName, err)
		}
		if indexDef == "" {
			t.Fatalf("expected index %s to exist after Phase 4 migrations", indexName)
		}
		if expectedPredicate == "" {
			continue
		}
		if len(indexDef) < len(expectedPredicate) {
			t.Fatalf("expected partial index predicate %q in %q", expectedPredicate, indexDef)
		}
	}
}

func TestPhase4MigrationsConstraintsAndDefaults(t *testing.T) {
	pool := openPhase2TestPool(t)
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })

	f := seedPhase2Fixture(t, ctx, tx)

	var hbID uuid.UUID
	var clientVersion, driftStatus string
	var activeConfigVersion int
	if err := tx.QueryRow(ctx, `
		INSERT INTO instance_heartbeats (
			organization_id, project_id, environment_id, service_id, instance_id, client_type
		) VALUES ($1, $2, $3, $4, 'pod-payment-7f9b2', 'SDK_GO')
		RETURNING id, client_version, drift_status, active_config_version
	`, f.orgID, f.projectID, f.envID, f.serviceID).Scan(&hbID, &clientVersion, &driftStatus, &activeConfigVersion); err != nil {
		t.Fatalf("insert instance_heartbeat: %v", err)
	}
	if hbID == uuid.Nil || clientVersion != "1.0.0" || driftStatus != "IN_SYNC" || activeConfigVersion != 0 {
		t.Fatalf("unexpected instance_heartbeat defaults: id=%v clientVersion=%q driftStatus=%q activeConfigVersion=%d", hbID, clientVersion, driftStatus, activeConfigVersion)
	}

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO instance_heartbeats (
			organization_id, project_id, environment_id, service_id, instance_id, client_type
		) VALUES ($1, $2, $3, $4, 'pod-payment-7f9b2', 'CLI')
	`, f.orgID, f.projectID, f.envID, f.serviceID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO instance_heartbeats (
			organization_id, project_id, environment_id, service_id, instance_id, client_type
		) VALUES ($1, $2, $3, $4, 'pod-bad-client', 'SDK_PYTHON')
	`, f.orgID, f.projectID, f.envID, f.serviceID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO instance_heartbeats (
			organization_id, project_id, environment_id, service_id, instance_id, client_type, drift_status
		) VALUES ($1, $2, $3, $4, 'pod-bad-drift', 'CLI', 'UNKNOWN')
	`, f.orgID, f.projectID, f.envID, f.serviceID)

	var crID uuid.UUID
	if err := tx.QueryRow(ctx, `
		INSERT INTO change_requests (
			organization_id, project_id, environment_id, target_type, target_id,
			title, reason, proposed_changes, requested_by, idempotency_key
		) VALUES (
			$1, $2, $3, 'SERVICE_CONFIG', $4,
			'Bump payment pool', 'Scale pool size', '[]'::jsonb, $5, $6
		) RETURNING id
	`, f.orgID, f.projectID, f.envID, f.serviceID, f.userID, "cr-"+uuid.NewString()[:8]).Scan(&crID); err != nil {
		t.Fatalf("seed change_request: %v", err)
	}

	var rolloutID uuid.UUID
	var rolloutStatus string
	var totalInstances int
	if err := tx.QueryRow(ctx, `
		INSERT INTO service_rollouts (
			organization_id, project_id, environment_id, change_request_id, service_id
		) VALUES ($1, $2, $3, $4, $5)
		RETURNING id, status, total_instances
	`, f.orgID, f.projectID, f.envID, crID, f.serviceID).Scan(&rolloutID, &rolloutStatus, &totalInstances); err != nil {
		t.Fatalf("insert service_rollout: %v", err)
	}
	if rolloutID == uuid.Nil || rolloutStatus != "IN_PROGRESS" || totalInstances != 0 {
		t.Fatalf("unexpected service_rollout defaults: id=%v status=%q totalInstances=%d", rolloutID, rolloutStatus, totalInstances)
	}

	assertExecFailsSQLState(t, ctx, tx, "23505", `
		INSERT INTO service_rollouts (
			organization_id, project_id, environment_id, change_request_id, service_id
		) VALUES ($1, $2, $3, $4, $5)
	`, f.orgID, f.projectID, f.envID, crID, f.serviceID)

	assertExecFailsSQLState(t, ctx, tx, "23514", `
		INSERT INTO service_rollouts (
			organization_id, project_id, environment_id, change_request_id, service_id, status
		) VALUES ($1, $2, $3, $4, $5, 'CANCELLED')
	`, f.orgID, f.projectID, f.envID, crID, f.serviceID)

	if _, err := tx.Exec(ctx, `DELETE FROM change_requests WHERE id = $1`, crID); err != nil {
		t.Fatalf("delete change_request: %v", err)
	}
	var remainingRollouts int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM service_rollouts WHERE id = $1`, rolloutID).Scan(&remainingRollouts); err != nil {
		t.Fatalf("count service_rollouts after cascade delete: %v", err)
	}
	if remainingRollouts != 0 {
		t.Fatalf("expected service_rollout cascade delete when change_request deleted, found %d", remainingRollouts)
	}
}
