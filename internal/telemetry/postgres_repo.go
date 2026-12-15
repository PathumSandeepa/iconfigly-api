package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type postgresRepository struct {
	txManager *database.TxManager
}

func NewPostgresRepository(txManager *database.TxManager) TelemetryRepository {
	return &postgresRepository{txManager: txManager}
}

type postgresOutboxEnqueuer struct {
	txManager *database.TxManager
}

func NewPostgresOutboxEnqueuer(txManager *database.TxManager) OutboxEnqueuer {
	return &postgresOutboxEnqueuer{txManager: txManager}
}

func (o *postgresOutboxEnqueuer) Enqueue(
	ctx context.Context,
	orgID uuid.UUID,
	projectID, envID *uuid.UUID,
	eventType string,
	payload map[string]any,
) error {
	conn := o.txManager.Conn(ctx)

	if payload == nil {
		payload = map[string]any{}
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal outbox payload: %w", err)
	}

	if _, err := conn.Exec(ctx, `
		INSERT INTO outbox_events (
			id, organization_id, project_id, environment_id, event_type, payload
		) VALUES ($1, $2, $3, $4, $5, $6)
	`, uuid.Must(uuid.NewV7()), orgID, projectID, envID, eventType, payloadBytes); err != nil {
		return fmt.Errorf("insert outbox event: %w", err)
	}

	return nil
}

func (r *postgresRepository) UpsertHeartbeat(ctx context.Context, hb *InstanceHeartbeat) error {
	conn := r.txManager.Conn(ctx)

	if hb.ID == uuid.Nil {
		hb.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if hb.StartedAt.IsZero() {
		hb.StartedAt = now
	}
	if hb.LastSeenAt.IsZero() {
		hb.LastSeenAt = now
	}

	resVersions := hb.ActiveResourceVersions
	if resVersions == nil {
		resVersions = map[string]int{}
	}
	resBytes, err := json.Marshal(resVersions)
	if err != nil {
		return fmt.Errorf("marshal active_resource_versions: %w", err)
	}

	secVersions := hb.ActiveSecretVersions
	if secVersions == nil {
		secVersions = map[string]int{}
	}
	secBytes, err := json.Marshal(secVersions)
	if err != nil {
		return fmt.Errorf("marshal active_secret_versions: %w", err)
	}

	reasons := hb.DriftReasons
	if reasons == nil {
		reasons = []DriftReason{}
	}
	reasonsBytes, err := json.Marshal(reasons)
	if err != nil {
		return fmt.Errorf("marshal drift_reasons: %w", err)
	}

	_, err = conn.Exec(ctx, `
		INSERT INTO instance_heartbeats (
			id, organization_id, project_id, environment_id, service_id,
			instance_id, hostname, client_type, client_version, deployment_version,
			active_config_version, active_resource_versions, active_secret_versions,
			bundle_checksum, drift_status, drift_reasons, started_at, last_seen_at, deregistered_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12, $13,
			$14, $15, $16, $17, $18, NULL
		)
		ON CONFLICT (environment_id, service_id, instance_id) DO UPDATE SET
			hostname = EXCLUDED.hostname,
			client_type = EXCLUDED.client_type,
			client_version = EXCLUDED.client_version,
			deployment_version = EXCLUDED.deployment_version,
			active_config_version = EXCLUDED.active_config_version,
			active_resource_versions = EXCLUDED.active_resource_versions,
			active_secret_versions = EXCLUDED.active_secret_versions,
			bundle_checksum = EXCLUDED.bundle_checksum,
			drift_status = EXCLUDED.drift_status,
			drift_reasons = EXCLUDED.drift_reasons,
			last_seen_at = EXCLUDED.last_seen_at,
			deregistered_at = NULL
	`,
		hb.ID,
		hb.OrganizationID,
		hb.ProjectID,
		hb.EnvironmentID,
		hb.ServiceID,
		hb.InstanceID,
		hb.Hostname,
		string(hb.ClientType),
		hb.ClientVersion,
		hb.DeploymentVersion,
		hb.ActiveConfigVersion,
		resBytes,
		secBytes,
		hb.BundleChecksum,
		string(hb.DriftStatus),
		reasonsBytes,
		hb.StartedAt,
		hb.LastSeenAt,
	)
	if err != nil {
		return fmt.Errorf("upsert instance heartbeat: %w", err)
	}

	return nil
}

func (r *postgresRepository) MarkInstanceDeregistered(
	ctx context.Context,
	orgID, serviceID, envID uuid.UUID,
	instanceID string,
	now time.Time,
) error {
	conn := r.txManager.Conn(ctx)
	ts := now.UTC().Truncate(time.Microsecond)

	if _, err := conn.Exec(ctx, `
		UPDATE instance_heartbeats
		SET drift_status = 'DEREGISTERED',
		    deregistered_at = $5,
		    last_seen_at = $5
		WHERE organization_id = $1
		  AND service_id = $2
		  AND environment_id = $3
		  AND instance_id = $4
	`, orgID, serviceID, envID, instanceID, ts); err != nil {
		return fmt.Errorf("deregister instance heartbeat: %w", err)
	}

	return nil
}

func (r *postgresRepository) ListActiveHeartbeats(
	ctx context.Context,
	orgID, serviceID, envID uuid.UUID,
) ([]InstanceHeartbeat, error) {
	conn := r.txManager.Conn(ctx)

	rows, err := conn.Query(ctx, `
		SELECT id, organization_id, project_id, environment_id, service_id,
		       instance_id, hostname, client_type, client_version, deployment_version,
		       active_config_version, active_resource_versions, active_secret_versions,
		       bundle_checksum, drift_status, drift_reasons, started_at, last_seen_at, deregistered_at
		FROM instance_heartbeats
		WHERE organization_id = $1
		  AND service_id = $2
		  AND environment_id = $3
		  AND drift_status <> 'DEREGISTERED'
		ORDER BY last_seen_at DESC
	`, orgID, serviceID, envID)
	if err != nil {
		return nil, fmt.Errorf("query active heartbeats: %w", err)
	}
	defer rows.Close()

	list := make([]InstanceHeartbeat, 0)
	for rows.Next() {
		hb, err := scanHeartbeat(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, hb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active heartbeats: %w", err)
	}

	return list, nil
}

func (r *postgresRepository) UpdateHeartbeatDrift(
	ctx context.Context,
	id uuid.UUID,
	status DriftStatus,
	reasons []DriftReason,
) error {
	conn := r.txManager.Conn(ctx)

	if reasons == nil {
		reasons = []DriftReason{}
	}
	reasonsBytes, err := json.Marshal(reasons)
	if err != nil {
		return fmt.Errorf("marshal drift_reasons: %w", err)
	}

	if _, err := conn.Exec(ctx, `
		UPDATE instance_heartbeats
		SET drift_status = $2,
		    drift_reasons = $3
		WHERE id = $1
	`, id, string(status), reasonsBytes); err != nil {
		return fmt.Errorf("update heartbeat drift: %w", err)
	}

	return nil
}

func (r *postgresRepository) SupersedeInProgressRollouts(
	ctx context.Context,
	orgID, serviceID, envID uuid.UUID,
	now time.Time,
) error {
	conn := r.txManager.Conn(ctx)
	ts := now.UTC().Truncate(time.Microsecond)

	if _, err := conn.Exec(ctx, `
		UPDATE service_rollouts
		SET status = 'SUPERSEDED',
		    updated_at = $4
		WHERE organization_id = $1
		  AND service_id = $2
		  AND environment_id = $3
		  AND status = 'IN_PROGRESS'
	`, orgID, serviceID, envID, ts); err != nil {
		return fmt.Errorf("supersede in-progress rollouts: %w", err)
	}

	return nil
}

func (r *postgresRepository) CreateServiceRollout(ctx context.Context, rollout *ServiceRollout) error {
	conn := r.txManager.Conn(ctx)

	if rollout.ID == uuid.Nil {
		rollout.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if rollout.StartedAt.IsZero() {
		rollout.StartedAt = now
	}
	if rollout.UpdatedAt.IsZero() {
		rollout.UpdatedAt = now
	}

	resVersions := rollout.ExpectedResourceVersions
	if resVersions == nil {
		resVersions = map[string]int{}
	}
	resBytes, err := json.Marshal(resVersions)
	if err != nil {
		return fmt.Errorf("marshal expected_resource_versions: %w", err)
	}

	secVersions := rollout.ExpectedSecretVersions
	if secVersions == nil {
		secVersions = map[string]int{}
	}
	secBytes, err := json.Marshal(secVersions)
	if err != nil {
		return fmt.Errorf("marshal expected_secret_versions: %w", err)
	}

	if _, err := conn.Exec(ctx, `
		INSERT INTO service_rollouts (
			id, organization_id, project_id, environment_id, change_request_id, service_id,
			expected_config_version, expected_resource_versions, expected_secret_versions,
			total_instances, updated_instances, drifted_instances, stale_instances,
			status, started_at, completed_at, stalled_alerted_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9,
			$10, $11, $12, $13,
			$14, $15, $16, $17, $18
		)
	`,
		rollout.ID,
		rollout.OrganizationID,
		rollout.ProjectID,
		rollout.EnvironmentID,
		rollout.ChangeRequestID,
		rollout.ServiceID,
		rollout.ExpectedConfigVersion,
		resBytes,
		secBytes,
		rollout.TotalInstances,
		rollout.UpdatedInstances,
		rollout.DriftedInstances,
		rollout.StaleInstances,
		string(rollout.Status),
		rollout.StartedAt,
		rollout.CompletedAt,
		rollout.StalledAlertedAt,
		rollout.UpdatedAt,
	); err != nil {
		return fmt.Errorf("insert service rollout: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetInProgressRollout(
	ctx context.Context,
	orgID, serviceID, envID uuid.UUID,
) (*ServiceRollout, error) {
	conn := r.txManager.Conn(ctx)

	row := conn.QueryRow(ctx, `
		SELECT id, organization_id, project_id, environment_id, change_request_id, service_id,
		       expected_config_version, expected_resource_versions, expected_secret_versions,
		       total_instances, updated_instances, drifted_instances, stale_instances,
		       status, started_at, completed_at, stalled_alerted_at, updated_at
		FROM service_rollouts
		WHERE organization_id = $1
		  AND service_id = $2
		  AND environment_id = $3
		  AND status = 'IN_PROGRESS'
		ORDER BY started_at DESC
		LIMIT 1
	`, orgID, serviceID, envID)

	rollout, err := scanServiceRollout(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}

	return rollout, nil
}

func (r *postgresRepository) UpdateServiceRollout(ctx context.Context, rollout *ServiceRollout) error {
	conn := r.txManager.Conn(ctx)
	ts := rollout.UpdatedAt.UTC().Truncate(time.Microsecond)
	if ts.IsZero() {
		ts = time.Now().UTC().Truncate(time.Microsecond)
	}

	if _, err := conn.Exec(ctx, `
		UPDATE service_rollouts
		SET total_instances = $2,
		    updated_instances = $3,
		    drifted_instances = $4,
		    stale_instances = $5,
		    status = $6,
		    completed_at = $7,
		    stalled_alerted_at = $8,
		    updated_at = $9
		WHERE id = $1
	`,
		rollout.ID,
		rollout.TotalInstances,
		rollout.UpdatedInstances,
		rollout.DriftedInstances,
		rollout.StaleInstances,
		string(rollout.Status),
		rollout.CompletedAt,
		rollout.StalledAlertedAt,
		ts,
	); err != nil {
		return fmt.Errorf("update service rollout: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetServiceNameByID(ctx context.Context, orgID, serviceID uuid.UUID) (string, error) {
	conn := r.txManager.Conn(ctx)

	var name string
	if err := conn.QueryRow(ctx, `
		SELECT name
		FROM services
		WHERE organization_id = $1 AND id = $2
	`, orgID, serviceID).Scan(&name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", apperror.NotFound("service")
		}
		return "", fmt.Errorf("query service name: %w", err)
	}

	return name, nil
}

func (r *postgresRepository) GetChangeScopeMeta(
	ctx context.Context,
	orgID, projectID, changeID uuid.UUID,
) (*ChangeScopeMeta, error) {
	conn := r.txManager.Conn(ctx)

	var meta ChangeScopeMeta
	if err := conn.QueryRow(ctx, `
		SELECT environment_id, target_type, target_id
		FROM change_requests
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`, orgID, projectID, changeID).Scan(&meta.EnvironmentID, &meta.TargetType, &meta.TargetID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("change request")
		}
		return nil, fmt.Errorf("query change request scope: %w", err)
	}

	return &meta, nil
}

func (r *postgresRepository) ListRolloutsByChangeRequest(
	ctx context.Context,
	orgID, projectID, changeID uuid.UUID,
) ([]ServiceRolloutView, error) {
	conn := r.txManager.Conn(ctx)

	rows, err := conn.Query(ctx, `
		SELECT sr.id, sr.organization_id, sr.project_id, sr.environment_id, sr.change_request_id, sr.service_id,
		       sr.expected_config_version, sr.expected_resource_versions, sr.expected_secret_versions,
		       sr.total_instances, sr.updated_instances, sr.drifted_instances, sr.stale_instances,
		       sr.status, sr.started_at, sr.completed_at, sr.stalled_alerted_at, sr.updated_at,
		       s.slug, s.name
		FROM service_rollouts sr
		JOIN services s ON s.id = sr.service_id
		WHERE sr.organization_id = $1
		  AND sr.project_id = $2
		  AND sr.change_request_id = $3
		ORDER BY s.slug ASC
	`, orgID, projectID, changeID)
	if err != nil {
		return nil, fmt.Errorf("query change rollouts: %w", err)
	}
	defer rows.Close()

	list := make([]ServiceRolloutView, 0)
	for rows.Next() {
		var view ServiceRolloutView
		var resBytes, secBytes []byte
		var rawStatus string
		if err := rows.Scan(
			&view.ID,
			&view.OrganizationID,
			&view.ProjectID,
			&view.EnvironmentID,
			&view.ChangeRequestID,
			&view.ServiceID,
			&view.ExpectedConfigVersion,
			&resBytes,
			&secBytes,
			&view.TotalInstances,
			&view.UpdatedInstances,
			&view.DriftedInstances,
			&view.StaleInstances,
			&rawStatus,
			&view.StartedAt,
			&view.CompletedAt,
			&view.StalledAlertedAt,
			&view.UpdatedAt,
			&view.ServiceSlug,
			&view.ServiceName,
		); err != nil {
			return nil, fmt.Errorf("scan service rollout view: %w", err)
		}
		view.Status = RolloutStatus(rawStatus)
		view.ExpectedResourceVersions = unmarshalVersionMap(resBytes)
		view.ExpectedSecretVersions = unmarshalVersionMap(secBytes)
		view.ProgressPercentage = CalculateRolloutPercentage(view.UpdatedInstances, view.TotalInstances)
		view.DriftedInstancesList = make([]InstanceHeartbeat, 0)
		list = append(list, view)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate service rollouts: %w", err)
	}

	return list, nil
}

func (r *postgresRepository) MarkStaleHeartbeats(ctx context.Context, cutoff time.Time) ([]StaleHeartbeatRef, error) {
	conn := r.txManager.Conn(ctx)
	ts := cutoff.UTC().Truncate(time.Microsecond)

	rows, err := conn.Query(ctx, `
		UPDATE instance_heartbeats
		SET drift_status = 'STALE'
		WHERE drift_status IN ('IN_SYNC', 'DRIFTED')
		  AND last_seen_at <= $1
		RETURNING organization_id, service_id, environment_id, instance_id
	`, ts)
	if err != nil {
		return nil, fmt.Errorf("mark stale heartbeats: %w", err)
	}
	defer rows.Close()

	refs := make([]StaleHeartbeatRef, 0)
	for rows.Next() {
		var ref StaleHeartbeatRef
		if err := rows.Scan(&ref.OrganizationID, &ref.ServiceID, &ref.EnvironmentID, &ref.InstanceID); err != nil {
			return nil, fmt.Errorf("scan stale heartbeat ref: %w", err)
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate stale heartbeat refs: %w", err)
	}

	return refs, nil
}

func (r *postgresRepository) ListStalledRolloutCandidates(ctx context.Context, cutoff time.Time) ([]StalledRolloutCandidate, error) {
	conn := r.txManager.Conn(ctx)
	ts := cutoff.UTC().Truncate(time.Microsecond)

	rows, err := conn.Query(ctx, `
		SELECT sr.id, sr.organization_id, sr.project_id, sr.environment_id, sr.change_request_id, sr.service_id,
		       sr.expected_config_version, sr.expected_resource_versions, sr.expected_secret_versions,
		       sr.total_instances, sr.updated_instances, sr.drifted_instances, sr.stale_instances,
		       sr.status, sr.started_at, sr.completed_at, sr.stalled_alerted_at, sr.updated_at,
		       s.slug, s.name, s.owner_team_id, t.name, e.slug, e.is_production, cr.requested_by
		FROM service_rollouts sr
		JOIN services s ON s.id = sr.service_id
		JOIN teams t ON t.id = s.owner_team_id
		JOIN environments e ON e.id = sr.environment_id
		JOIN change_requests cr ON cr.id = sr.change_request_id
		WHERE sr.status = 'IN_PROGRESS'
		  AND sr.started_at <= $1
		  AND sr.drifted_instances > 0
		ORDER BY sr.started_at ASC
	`, ts)
	if err != nil {
		return nil, fmt.Errorf("query stalled rollout candidates: %w", err)
	}
	defer rows.Close()

	candidates := make([]StalledRolloutCandidate, 0)
	for rows.Next() {
		var cand StalledRolloutCandidate
		var resBytes, secBytes []byte
		var rawStatus string
		if err := rows.Scan(
			&cand.ID,
			&cand.OrganizationID,
			&cand.ProjectID,
			&cand.EnvironmentID,
			&cand.ChangeRequestID,
			&cand.ServiceID,
			&cand.ExpectedConfigVersion,
			&resBytes,
			&secBytes,
			&cand.TotalInstances,
			&cand.UpdatedInstances,
			&cand.DriftedInstances,
			&cand.StaleInstances,
			&rawStatus,
			&cand.StartedAt,
			&cand.CompletedAt,
			&cand.StalledAlertedAt,
			&cand.UpdatedAt,
			&cand.ServiceSlug,
			&cand.ServiceName,
			&cand.OwnerTeamID,
			&cand.OwnerTeamName,
			&cand.EnvironmentSlug,
			&cand.IsProduction,
			&cand.RequestedBy,
		); err != nil {
			return nil, fmt.Errorf("scan stalled rollout candidate: %w", err)
		}
		cand.Status = RolloutStatus(rawStatus)
		cand.ExpectedResourceVersions = unmarshalVersionMap(resBytes)
		cand.ExpectedSecretVersions = unmarshalVersionMap(secBytes)
		candidates = append(candidates, cand)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate stalled rollout candidates: %w", err)
	}

	return candidates, nil
}

func (r *postgresRepository) MarkRolloutStalled(ctx context.Context, rolloutID uuid.UUID, now time.Time) (bool, error) {
	conn := r.txManager.Conn(ctx)
	ts := now.UTC().Truncate(time.Microsecond)

	tag, err := conn.Exec(ctx, `
		UPDATE service_rollouts
		SET status = 'STALLED',
		    stalled_alerted_at = $2,
		    updated_at = $2
		WHERE id = $1
		  AND status = 'IN_PROGRESS'
	`, rolloutID, ts)
	if err != nil {
		return false, fmt.Errorf("mark rollout stalled: %w", err)
	}

	return tag.RowsAffected() > 0, nil
}

func (r *postgresRepository) PruneHistoricalHeartbeats(ctx context.Context, cutoff time.Time) (int, error) {
	conn := r.txManager.Conn(ctx)
	ts := cutoff.UTC().Truncate(time.Microsecond)

	tag, err := conn.Exec(ctx, `
		DELETE FROM instance_heartbeats
		WHERE drift_status IN ('DEREGISTERED', 'STALE')
		  AND last_seen_at <= $1
	`, ts)
	if err != nil {
		return 0, fmt.Errorf("prune historical heartbeats: %w", err)
	}

	return int(tag.RowsAffected()), nil
}

func scanHeartbeat(row pgx.Row) (InstanceHeartbeat, error) {
	var hb InstanceHeartbeat
	var rawClientType, rawDriftStatus string
	var resBytes, secBytes, reasonBytes []byte

	if err := row.Scan(
		&hb.ID,
		&hb.OrganizationID,
		&hb.ProjectID,
		&hb.EnvironmentID,
		&hb.ServiceID,
		&hb.InstanceID,
		&hb.Hostname,
		&rawClientType,
		&hb.ClientVersion,
		&hb.DeploymentVersion,
		&hb.ActiveConfigVersion,
		&resBytes,
		&secBytes,
		&hb.BundleChecksum,
		&rawDriftStatus,
		&reasonBytes,
		&hb.StartedAt,
		&hb.LastSeenAt,
		&hb.DeregisteredAt,
	); err != nil {
		return InstanceHeartbeat{}, fmt.Errorf("scan instance heartbeat: %w", err)
	}

	hb.ClientType = ClientType(rawClientType)
	hb.DriftStatus = DriftStatus(rawDriftStatus)
	hb.ActiveResourceVersions = unmarshalVersionMap(resBytes)
	hb.ActiveSecretVersions = unmarshalVersionMap(secBytes)

	hb.DriftReasons = make([]DriftReason, 0)
	if len(reasonBytes) > 0 {
		if err := json.Unmarshal(reasonBytes, &hb.DriftReasons); err != nil {
			return InstanceHeartbeat{}, fmt.Errorf("unmarshal drift_reasons: %w", err)
		}
	}

	return hb, nil
}

func scanServiceRollout(row pgx.Row) (*ServiceRollout, error) {
	var rollout ServiceRollout
	var resBytes, secBytes []byte
	var rawStatus string

	if err := row.Scan(
		&rollout.ID,
		&rollout.OrganizationID,
		&rollout.ProjectID,
		&rollout.EnvironmentID,
		&rollout.ChangeRequestID,
		&rollout.ServiceID,
		&rollout.ExpectedConfigVersion,
		&resBytes,
		&secBytes,
		&rollout.TotalInstances,
		&rollout.UpdatedInstances,
		&rollout.DriftedInstances,
		&rollout.StaleInstances,
		&rawStatus,
		&rollout.StartedAt,
		&rollout.CompletedAt,
		&rollout.StalledAlertedAt,
		&rollout.UpdatedAt,
	); err != nil {
		return nil, err
	}

	rollout.Status = RolloutStatus(rawStatus)
	rollout.ExpectedResourceVersions = unmarshalVersionMap(resBytes)
	rollout.ExpectedSecretVersions = unmarshalVersionMap(secBytes)
	return &rollout, nil
}

func unmarshalVersionMap(raw []byte) map[string]int {
	out := make(map[string]int)
	if len(raw) == 0 {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		return make(map[string]int)
	}
	return out
}
