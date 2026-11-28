package secretref

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type postgresRepository struct {
	txManager *database.TxManager
}

// NewPostgresRepository creates a PostgreSQL-backed SecretRefRepository.
func NewPostgresRepository(txManager *database.TxManager) SecretRefRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) Create(ctx context.Context, ref *SecretRef) error {
	conn := r.txManager.Conn(ctx)

	if ref.ID == uuid.Nil {
		ref.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if ref.CreatedAt.IsZero() {
		ref.CreatedAt = now
	}
	if ref.UpdatedAt.IsZero() {
		ref.UpdatedAt = now
	}
	if ref.LastRotatedAt.IsZero() {
		ref.LastRotatedAt = now
	}
	if ref.VersionHint <= 0 {
		ref.VersionHint = 1
	}

	query := `
		INSERT INTO secret_refs (
			id, organization_id, project_id, environment_id,
			resource_id, service_id, ref_key, provider_type,
			secret_uri, version_hint, rotation_interval_days,
			last_rotated_at, created_by, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	`

	_, err := conn.Exec(ctx, query,
		ref.ID,
		ref.OrganizationID,
		ref.ProjectID,
		ref.EnvironmentID,
		ref.ResourceID,
		ref.ServiceID,
		ref.RefKey,
		string(ref.ProviderType),
		ref.SecretURI.String(),
		ref.VersionHint,
		ref.RotationIntervalDays,
		ref.LastRotatedAt,
		ref.CreatedBy,
		ref.CreatedAt,
		ref.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return apperror.Conflict("secret reference with this key already exists for target in environment")
		}
		return fmt.Errorf("insert secret reference: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetByID(ctx context.Context, orgID, projectID, secretRefID uuid.UUID) (*SecretRef, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, project_id, environment_id,
		       resource_id, service_id, ref_key, provider_type,
		       secret_uri, version_hint, rotation_interval_days,
		       last_rotated_at, created_by, created_at, updated_at
		FROM secret_refs
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`

	return scanSecretRef(conn.QueryRow(ctx, query, orgID, projectID, secretRefID))
}

func (r *postgresRepository) List(ctx context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*SecretRef, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, project_id, environment_id,
		       resource_id, service_id, ref_key, provider_type,
		       secret_uri, version_hint, rotation_interval_days,
		       last_rotated_at, created_by, created_at, updated_at
		FROM secret_refs
		WHERE organization_id = $1 AND project_id = $2
	`
	args := []any{orgID, projectID}
	argIdx := 3

	if filter.EnvironmentID != nil {
		query += fmt.Sprintf(" AND environment_id = $%d", argIdx)
		args = append(args, *filter.EnvironmentID)
		argIdx++
	}
	if filter.ResourceID != nil {
		query += fmt.Sprintf(" AND resource_id = $%d", argIdx)
		args = append(args, *filter.ResourceID)
		argIdx++
	}
	if filter.ServiceID != nil {
		query += fmt.Sprintf(" AND service_id = $%d", argIdx)
		args = append(args, *filter.ServiceID)
		argIdx++
	}

	query += " ORDER BY ref_key ASC"

	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query secret references: %w", err)
	}
	defer rows.Close()

	var refs []*SecretRef
	for rows.Next() {
		ref, err := scanSecretRef(rows)
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate secret references: %w", err)
	}

	return refs, nil
}

func (r *postgresRepository) UpdateRotation(
	ctx context.Context,
	orgID, secretRefID uuid.UUID,
	newVersion int,
	rotatedAt time.Time,
) (*SecretRef, error) {
	conn := r.txManager.Conn(ctx)
	ts := rotatedAt.UTC().Truncate(time.Microsecond)

	query := `
		UPDATE secret_refs
		SET version_hint = $3, last_rotated_at = $4, updated_at = $4
		WHERE organization_id = $1 AND id = $2
		RETURNING id, organization_id, project_id, environment_id,
		          resource_id, service_id, ref_key, provider_type,
		          secret_uri, version_hint, rotation_interval_days,
		          last_rotated_at, created_by, created_at, updated_at
	`

	return scanSecretRef(conn.QueryRow(ctx, query, orgID, secretRefID, newVersion, ts))
}

func scanSecretRef(row pgx.Row) (*SecretRef, error) {
	var ref SecretRef
	var rawProvider string
	var rawURI string

	err := row.Scan(
		&ref.ID,
		&ref.OrganizationID,
		&ref.ProjectID,
		&ref.EnvironmentID,
		&ref.ResourceID,
		&ref.ServiceID,
		&ref.RefKey,
		&rawProvider,
		&rawURI,
		&ref.VersionHint,
		&ref.RotationIntervalDays,
		&ref.LastRotatedAt,
		&ref.CreatedBy,
		&ref.CreatedAt,
		&ref.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("secret reference")
		}
		return nil, fmt.Errorf("scan secret reference: %w", err)
	}

	ref.ProviderType = ProviderType(rawProvider)
	ref.SecretURI = SecretURI(rawURI)
	return &ref, nil
}
