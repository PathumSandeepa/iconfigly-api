package approval

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

type postgresRepository struct {
	txManager *database.TxManager
}

// NewPostgresRepository creates a PostgreSQL-backed ApprovalRepository.
func NewPostgresRepository(txManager *database.TxManager) ApprovalRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) Create(ctx context.Context, d *ApprovalDecision) error {
	conn := r.txManager.Conn(ctx)

	if d.ID == uuid.Nil {
		d.ID = uuid.Must(uuid.NewV7())
	}
	if d.DecidedAt.IsZero() {
		d.DecidedAt = time.Now().UTC().Truncate(time.Microsecond)
	}

	query := `
		INSERT INTO approvals (
			id, organization_id, change_request_id,
			approver_user_id, approver_role, decision, comment, decided_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`

	_, err := conn.Exec(ctx, query,
		d.ID,
		d.OrganizationID,
		d.ChangeRequestID,
		d.ApproverUserID,
		d.ApproverRole,
		string(d.Decision),
		d.Comment,
		d.DecidedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return apperror.Conflict("reviewer has already submitted a decision for this change request")
		}
		return fmt.Errorf("insert approval decision: %w", err)
	}

	return nil
}

func (r *postgresRepository) ListByChangeRequest(ctx context.Context, orgID, changeRequestID uuid.UUID) ([]*ApprovalDecision, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, change_request_id,
		       approver_user_id, approver_role, decision, comment, decided_at
		FROM approvals
		WHERE organization_id = $1 AND change_request_id = $2
		ORDER BY decided_at ASC
	`

	rows, err := conn.Query(ctx, query, orgID, changeRequestID)
	if err != nil {
		return nil, fmt.Errorf("query approval decisions: %w", err)
	}
	defer rows.Close()

	var decisions []*ApprovalDecision
	for rows.Next() {
		var d ApprovalDecision
		var rawDecision string
		if err := rows.Scan(
			&d.ID,
			&d.OrganizationID,
			&d.ChangeRequestID,
			&d.ApproverUserID,
			&d.ApproverRole,
			&rawDecision,
			&d.Comment,
			&d.DecidedAt,
		); err != nil {
			return nil, fmt.Errorf("scan approval decision: %w", err)
		}
		d.Decision = DecisionType(rawDecision)
		decisions = append(decisions, &d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approval decisions: %w", err)
	}

	return decisions, nil
}
