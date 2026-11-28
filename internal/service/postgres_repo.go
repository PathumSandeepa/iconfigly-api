package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/valueobject"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type postgresRepository struct {
	txManager *database.TxManager
}

func NewPostgresRepository(txManager *database.TxManager) ServiceRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) Create(ctx context.Context, s *Service) error {
	conn := r.txManager.Conn(ctx)

	if s.ID == uuid.Nil {
		s.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	if s.UpdatedAt.IsZero() {
		s.UpdatedAt = now
	}

	query := `
		INSERT INTO services (
			id, organization_id, project_id, owner_team_id,
			slug, name, description, repo_url, runbook_url,
			created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := conn.Exec(ctx, query,
		s.ID,
		s.OrganizationID,
		s.ProjectID,
		s.OwnerTeamID,
		s.Slug.String(),
		s.Name,
		s.Description,
		s.RepoURL,
		s.RunbookURL,
		s.CreatedAt,
		s.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return apperror.Conflict("service with this slug already exists in project")
		}
		return fmt.Errorf("insert service: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*Service, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, project_id, owner_team_id,
		       slug, name, description, repo_url, runbook_url,
		       created_at, updated_at
		FROM services
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`
	return scanService(conn.QueryRow(ctx, query, orgID, projectID, serviceID))
}

func (r *postgresRepository) GetBySlug(ctx context.Context, orgID, projectID uuid.UUID, slug valueobject.Slug) (*Service, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, project_id, owner_team_id,
		       slug, name, description, repo_url, runbook_url,
		       created_at, updated_at
		FROM services
		WHERE organization_id = $1 AND project_id = $2 AND slug = $3
	`
	return scanService(conn.QueryRow(ctx, query, orgID, projectID, slug.String()))
}

func (r *postgresRepository) ListByProject(
	ctx context.Context,
	orgID, projectID uuid.UUID,
	ownerTeamID *uuid.UUID,
	search string,
) ([]*Service, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, project_id, owner_team_id,
		       slug, name, description, repo_url, runbook_url,
		       created_at, updated_at
		FROM services
		WHERE organization_id = $1 AND project_id = $2
	`
	args := []any{orgID, projectID}
	argIdx := 3

	if ownerTeamID != nil {
		query += fmt.Sprintf(" AND owner_team_id = $%d", argIdx)
		args = append(args, *ownerTeamID)
		argIdx++
	}

	if trimmedSearch := strings.TrimSpace(search); trimmedSearch != "" {
		query += fmt.Sprintf(" AND (name ILIKE $%d OR slug ILIKE $%d)", argIdx, argIdx)
		args = append(args, "%"+trimmedSearch+"%")
		argIdx++
	}

	query += " ORDER BY name ASC"

	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query services: %w", err)
	}
	defer rows.Close()

	var services []*Service
	for rows.Next() {
		s, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		services = append(services, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate services: %w", err)
	}

	return services, nil
}

func (r *postgresRepository) GetContextMetrics(
	ctx context.Context,
	orgID, projectID, serviceID, envID uuid.UUID,
) (ContextMetrics, error) {
	conn := r.txManager.Conn(ctx)

	const query = `
		SELECT
			COALESCE((
				SELECT MAX(ci.current_version_number)
				FROM config_items ci
				WHERE ci.organization_id = $1
				  AND ci.project_id = $2
				  AND ci.service_id = $3
				  AND ci.environment_id = $4
				  AND ci.is_deleted = FALSE
			), 0)::int AS active_config_version,
			(
				SELECT COUNT(*)::int
				FROM secret_refs sr
				WHERE sr.organization_id = $1
				  AND sr.project_id = $2
				  AND sr.environment_id = $4
				  AND (
					sr.service_id = $3
					OR sr.resource_id IN (
						SELECT b.resource_id
						FROM service_resource_bindings b
						WHERE b.organization_id = $1
						  AND b.service_id = $3
						  AND b.environment_id = $4
					)
				  )
			) AS secret_ref_count,
			(
				SELECT COUNT(*)::int
				FROM change_requests cr
				WHERE cr.organization_id = $1
				  AND cr.project_id = $2
				  AND cr.environment_id = $4
				  AND cr.status IN ('DRAFT', 'PENDING_APPROVAL', 'APPROVED', 'APPLYING')
				  AND (
					(cr.target_type = 'SERVICE_CONFIG' AND cr.target_id = $3)
					OR (
						cr.target_type = 'RESOURCE_METADATA'
						AND cr.target_id IN (
							SELECT b.resource_id
							FROM service_resource_bindings b
							WHERE b.organization_id = $1
							  AND b.service_id = $3
							  AND b.environment_id = $4
						)
					)
					OR (
						cr.target_type = 'SECRET_ROTATION'
						AND cr.target_id IN (
							SELECT sr.id
							FROM secret_refs sr
							WHERE sr.organization_id = $1
							  AND sr.project_id = $2
							  AND sr.environment_id = $4
							  AND (
								sr.service_id = $3
								OR sr.resource_id IN (
									SELECT b.resource_id
									FROM service_resource_bindings b
									WHERE b.organization_id = $1
									  AND b.service_id = $3
									  AND b.environment_id = $4
								)
							  )
						)
					)
				  )
			) AS pending_changes_count
	`

	var metrics ContextMetrics
	if err := conn.QueryRow(ctx, query, orgID, projectID, serviceID, envID).Scan(
		&metrics.ActiveConfigVersion,
		&metrics.SecretRefCount,
		&metrics.PendingChangesCount,
	); err != nil {
		return ContextMetrics{}, fmt.Errorf("query service context metrics: %w", err)
	}

	return metrics, nil
}

func scanService(row pgx.Row) (*Service, error) {
	var s Service
	var rawSlug string

	err := row.Scan(
		&s.ID,
		&s.OrganizationID,
		&s.ProjectID,
		&s.OwnerTeamID,
		&rawSlug,
		&s.Name,
		&s.Description,
		&s.RepoURL,
		&s.RunbookURL,
		&s.CreatedAt,
		&s.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("service")
		}
		return nil, fmt.Errorf("scan service: %w", err)
	}

	slug, err := valueobject.NewSlug(rawSlug)
	if err != nil {
		return nil, err
	}
	s.Slug = slug

	return &s, nil
}
