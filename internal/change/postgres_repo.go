package change

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/impact"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type postgresRepository struct {
	txManager *database.TxManager
}

// NewPostgresRepository creates a PostgreSQL-backed ChangeRequestRepository.
func NewPostgresRepository(txManager *database.TxManager) ChangeRequestRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) Create(ctx context.Context, cr *ChangeRequest) error {
	conn := r.txManager.Conn(ctx)

	if cr.ID == uuid.Nil {
		cr.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if cr.CreatedAt.IsZero() {
		cr.CreatedAt = now
	}
	if cr.UpdatedAt.IsZero() {
		cr.UpdatedAt = now
	}

	proposedBytes, err := json.Marshal(cr.ProposedChanges)
	if err != nil {
		return fmt.Errorf("marshal proposed changes: %w", err)
	}

	impactBytes := []byte("{}")
	if cr.ImpactSnapshot != nil {
		impactBytes, err = json.Marshal(cr.ImpactSnapshot)
		if err != nil {
			return fmt.Errorf("marshal impact snapshot: %w", err)
		}
	}

	query := `
		INSERT INTO change_requests (
			id, organization_id, project_id, environment_id, target_type, target_id,
			title, reason, status, risk_level, risk_score, proposed_changes, impact_snapshot,
			required_approvals, requested_by, applied_by, applied_at,
			rolled_back_by, rolled_back_at, rollback_change_request_id,
			failure_reason, idempotency_key, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11, $12, $13,
			$14, $15, $16, $17,
			$18, $19, $20,
			$21, $22, $23, $24
		)
	`

	_, err = conn.Exec(ctx, query,
		cr.ID, cr.OrganizationID, cr.ProjectID, cr.EnvironmentID, string(cr.TargetType), cr.TargetID,
		cr.Title, cr.Reason, string(cr.Status), string(cr.RiskLevel), cr.RiskScore, proposedBytes, impactBytes,
		cr.RequiredApprovals, cr.RequestedBy, cr.AppliedBy, cr.AppliedAt,
		cr.RolledBackBy, cr.RolledBackAt, cr.RollbackChangeRequestID,
		cr.FailureReason, cr.IdempotencyKey, cr.CreatedAt, cr.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return apperror.Conflict("a change request with this idempotency key already exists")
		}
		return fmt.Errorf("insert change request: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetByID(ctx context.Context, orgID, projectID, changeID uuid.UUID) (*ChangeRequest, error) {
	conn := r.txManager.Conn(ctx)

	query := changeRequestSelectCols + `
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`
	return scanChangeRequest(conn.QueryRow(ctx, query, orgID, projectID, changeID))
}

func (r *postgresRepository) GetByIdempotencyKey(ctx context.Context, orgID uuid.UUID, idempotencyKey string) (*ChangeRequest, error) {
	conn := r.txManager.Conn(ctx)

	query := changeRequestSelectCols + `
		WHERE organization_id = $1 AND idempotency_key = $2
	`
	return scanChangeRequest(conn.QueryRow(ctx, query, orgID, idempotencyKey))
}

func (r *postgresRepository) List(ctx context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*ChangeRequest, error) {
	conn := r.txManager.Conn(ctx)

	query := changeRequestSelectCols + `
		WHERE organization_id = $1 AND project_id = $2
	`
	args := []any{orgID, projectID}
	argIdx := 3

	if filter.EnvironmentID != nil {
		query += fmt.Sprintf(" AND environment_id = $%d", argIdx)
		args = append(args, *filter.EnvironmentID)
		argIdx++
	}
	if filter.Status != nil {
		query += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, string(*filter.Status))
		argIdx++
	}
	if filter.TargetID != nil {
		query += fmt.Sprintf(" AND target_id = $%d", argIdx)
		args = append(args, *filter.TargetID)
		argIdx++
	}

	query += " ORDER BY created_at DESC"

	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query change requests: %w", err)
	}
	defer rows.Close()

	var list []*ChangeRequest
	for rows.Next() {
		cr, err := scanChangeRequest(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, cr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate change requests: %w", err)
	}

	return list, nil
}

func (r *postgresRepository) Update(ctx context.Context, cr *ChangeRequest) error {
	conn := r.txManager.Conn(ctx)
	cr.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)

	proposedBytes, err := json.Marshal(cr.ProposedChanges)
	if err != nil {
		return fmt.Errorf("marshal proposed changes: %w", err)
	}

	impactBytes := []byte("{}")
	if cr.ImpactSnapshot != nil {
		impactBytes, err = json.Marshal(cr.ImpactSnapshot)
		if err != nil {
			return fmt.Errorf("marshal impact snapshot: %w", err)
		}
	}

	query := `
		UPDATE change_requests
		SET status = $3,
		    risk_level = $4,
		    risk_score = $5,
		    proposed_changes = $6,
		    impact_snapshot = $7,
		    required_approvals = $8,
		    applied_by = $9,
		    applied_at = $10,
		    rolled_back_by = $11,
		    rolled_back_at = $12,
		    rollback_change_request_id = $13,
		    failure_reason = $14,
		    updated_at = $15
		WHERE organization_id = $1 AND id = $2
	`

	tag, err := conn.Exec(ctx, query,
		cr.OrganizationID,
		cr.ID,
		string(cr.Status),
		string(cr.RiskLevel),
		cr.RiskScore,
		proposedBytes,
		impactBytes,
		cr.RequiredApprovals,
		cr.AppliedBy,
		cr.AppliedAt,
		cr.RolledBackBy,
		cr.RolledBackAt,
		cr.RollbackChangeRequestID,
		cr.FailureReason,
		cr.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("update change request: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperror.NotFound("change request")
	}

	return nil
}

const changeRequestSelectCols = `
	SELECT id, organization_id, project_id, environment_id, target_type, target_id,
	       title, reason, status, risk_level, risk_score, proposed_changes, impact_snapshot,
	       required_approvals, requested_by, applied_by, applied_at,
	       rolled_back_by, rolled_back_at, rollback_change_request_id,
	       failure_reason, idempotency_key, created_at, updated_at
	FROM change_requests
`

func scanChangeRequest(row pgx.Row) (*ChangeRequest, error) {
	var cr ChangeRequest
	var rawTargetType, rawStatus, rawRiskLevel string
	var proposedBytes, impactBytes []byte

	err := row.Scan(
		&cr.ID, &cr.OrganizationID, &cr.ProjectID, &cr.EnvironmentID, &rawTargetType, &cr.TargetID,
		&cr.Title, &cr.Reason, &rawStatus, &rawRiskLevel, &cr.RiskScore, &proposedBytes, &impactBytes,
		&cr.RequiredApprovals, &cr.RequestedBy, &cr.AppliedBy, &cr.AppliedAt,
		&cr.RolledBackBy, &cr.RolledBackAt, &cr.RollbackChangeRequestID,
		&cr.FailureReason, &cr.IdempotencyKey, &cr.CreatedAt, &cr.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("change request")
		}
		return nil, fmt.Errorf("scan change request: %w", err)
	}

	cr.TargetType = ChangeTargetType(rawTargetType)
	cr.Status = ChangeStatus(rawStatus)
	cr.RiskLevel = impact.RiskLevel(rawRiskLevel)

	if len(proposedBytes) > 0 {
		if err := json.Unmarshal(proposedBytes, &cr.ProposedChanges); err != nil {
			return nil, fmt.Errorf("unmarshal proposed changes: %w", err)
		}
	}
	if len(impactBytes) > 0 && string(impactBytes) != "{}" {
		var report impact.ImpactReport
		if err := json.Unmarshal(impactBytes, &report); err != nil {
			return nil, fmt.Errorf("unmarshal impact snapshot: %w", err)
		}
		cr.ImpactSnapshot = &report
	}

	return &cr, nil
}

type postgresOutboxEnqueuer struct {
	txManager *database.TxManager
}

// NewPostgresOutboxEnqueuer persists outbox_events rows inside the active transaction.
func NewPostgresOutboxEnqueuer(txManager *database.TxManager) OutboxEnqueuer {
	return &postgresOutboxEnqueuer{txManager: txManager}
}

func (o *postgresOutboxEnqueuer) Enqueue(ctx context.Context, event OutboxEventInput) error {
	conn := o.txManager.Conn(ctx)

	payload := event.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal outbox payload: %w", err)
	}

	query := `
		INSERT INTO outbox_events (
			id, organization_id, project_id, environment_id, event_type, payload
		) VALUES ($1, $2, $3, $4, $5, $6)
	`
	if _, err := conn.Exec(ctx, query,
		uuid.Must(uuid.NewV7()),
		event.OrganizationID,
		event.ProjectID,
		event.EnvironmentID,
		event.EventType,
		payloadBytes,
	); err != nil {
		return fmt.Errorf("insert outbox event: %w", err)
	}

	return nil
}
