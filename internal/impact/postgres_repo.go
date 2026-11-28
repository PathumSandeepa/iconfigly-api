package impact

import (
	"context"
	"fmt"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/google/uuid"
)

type postgresRepository struct {
	txManager *database.TxManager
}

// NewPostgresRepository creates a PostgreSQL-backed ImpactGraphRepository.
func NewPostgresRepository(txManager *database.TxManager) ImpactGraphRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) FindDirectBoundServices(
	ctx context.Context,
	orgID, projectID, envID, resourceID uuid.UUID,
) ([]AffectedServiceNode, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT s.id, s.slug, s.name, s.owner_team_id,
		       t.slug, t.name, srb.access_mode
		FROM service_resource_bindings srb
		JOIN services s ON s.id = srb.service_id
		JOIN teams t ON t.id = s.owner_team_id
		WHERE srb.organization_id = $1
		  AND srb.project_id = $2
		  AND srb.environment_id = $3
		  AND srb.resource_id = $4
		ORDER BY s.slug ASC
	`

	rows, err := conn.Query(ctx, query, orgID, projectID, envID, resourceID)
	if err != nil {
		return nil, fmt.Errorf("query direct bound services: %w", err)
	}
	defer rows.Close()

	var nodes []AffectedServiceNode
	for rows.Next() {
		var node AffectedServiceNode
		if err := rows.Scan(
			&node.ServiceID,
			&node.Slug,
			&node.Name,
			&node.OwnerTeamID,
			&node.OwnerTeamSlug,
			&node.OwnerTeamName,
			&node.AccessMode,
		); err != nil {
			return nil, fmt.Errorf("scan direct bound service: %w", err)
		}
		node.Distance = 1
		node.DependencyPath = []string{node.Slug}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate direct bound services: %w", err)
	}

	return nodes, nil
}

func (r *postgresRepository) FindTransitiveDependentServices(
	ctx context.Context,
	orgID, projectID, envID uuid.UUID,
	seedServiceIDs []uuid.UUID,
	maxDepth int,
) ([]AffectedServiceNode, error) {
	if len(seedServiceIDs) == 0 || maxDepth < 2 {
		return []AffectedServiceNode{}, nil
	}

	conn := r.txManager.Conn(ctx)

	// Walk upstream callers (callee -> caller) up to maxDepth hops, tracking visited UUIDs
	// so cyclic service dependencies terminate cleanly without infinite recursion.
	query := `
		WITH RECURSIVE upstream AS (
			SELECT
				caller.id AS service_id,
				caller.slug AS service_slug,
				caller.name AS service_name,
				caller.owner_team_id,
				t.slug AS owner_team_slug,
				t.name AS owner_team_name,
				2 AS distance,
				ARRAY[callee.slug, caller.slug]::TEXT[] AS dep_path,
				ARRAY[callee.id, caller.id]::UUID[] AS visited
			FROM service_dependencies sd
			JOIN services callee ON callee.id = sd.callee_service_id
			JOIN services caller ON caller.id = sd.caller_service_id
			JOIN teams t ON t.id = caller.owner_team_id
			WHERE sd.organization_id = $1
			  AND sd.project_id = $2
			  AND sd.environment_id = $3
			  AND sd.callee_service_id = ANY($4::uuid[])
			  AND NOT (caller.id = ANY($4::uuid[]))

			UNION ALL

			SELECT
				caller.id AS service_id,
				caller.slug AS service_slug,
				caller.name AS service_name,
				caller.owner_team_id,
				t.slug AS owner_team_slug,
				t.name AS owner_team_name,
				u.distance + 1 AS distance,
				u.dep_path || caller.slug,
				u.visited || caller.id
			FROM upstream u
			JOIN service_dependencies sd
			  ON sd.callee_service_id = u.service_id
			 AND sd.organization_id = $1
			 AND sd.project_id = $2
			 AND sd.environment_id = $3
			JOIN services caller ON caller.id = sd.caller_service_id
			JOIN teams t ON t.id = caller.owner_team_id
			WHERE u.distance < $5
			  AND NOT (caller.id = ANY(u.visited))
			  AND NOT (caller.id = ANY($4::uuid[]))
		)
		SELECT DISTINCT ON (service_id)
			service_id, service_slug, service_name, owner_team_id,
			owner_team_slug, owner_team_name, distance, dep_path
		FROM upstream
		ORDER BY service_id, distance ASC, dep_path ASC
	`

	rows, err := conn.Query(ctx, query, orgID, projectID, envID, seedServiceIDs, maxDepth)
	if err != nil {
		return nil, fmt.Errorf("query transitive dependent services: %w", err)
	}
	defer rows.Close()

	var nodes []AffectedServiceNode
	for rows.Next() {
		var node AffectedServiceNode
		if err := rows.Scan(
			&node.ServiceID,
			&node.Slug,
			&node.Name,
			&node.OwnerTeamID,
			&node.OwnerTeamSlug,
			&node.OwnerTeamName,
			&node.Distance,
			&node.DependencyPath,
		); err != nil {
			return nil, fmt.Errorf("scan transitive dependent service: %w", err)
		}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate transitive dependent services: %w", err)
	}

	return nodes, nil
}
