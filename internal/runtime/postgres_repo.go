package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type postgresRepository struct {
	txManager *database.TxManager
}

func NewPostgresRepository(txManager *database.TxManager) RuntimeRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) ResolveTarget(
	ctx context.Context,
	orgID uuid.UUID,
	projectRef, serviceRef, envRef string,
) (*ResolvedTarget, error) {
	conn := r.txManager.Conn(ctx)

	var projID uuid.UUID
	var projSlug string
	if parsedProjID, parseErr := uuid.Parse(projectRef); parseErr == nil {
		err := conn.QueryRow(ctx, `
			SELECT id, slug
			FROM projects
			WHERE organization_id = $1 AND (id = $2 OR slug = $3)
			LIMIT 1
		`, orgID, parsedProjID, projectRef).Scan(&projID, &projSlug)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, apperror.NotFound("project")
			}
			return nil, fmt.Errorf("resolve project: %w", err)
		}
	} else {
		err := conn.QueryRow(ctx, `
			SELECT id, slug
			FROM projects
			WHERE organization_id = $1 AND slug = $2
		`, orgID, projectRef).Scan(&projID, &projSlug)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, apperror.NotFound("project")
			}
			return nil, fmt.Errorf("resolve project: %w", err)
		}
	}

	var envID uuid.UUID
	var envSlug string
	err := conn.QueryRow(ctx, `
		SELECT id, slug
		FROM environments
		WHERE organization_id = $1 AND project_id = $2 AND slug = $3
	`, orgID, projID, envRef).Scan(&envID, &envSlug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("environment")
		}
		return nil, fmt.Errorf("resolve environment: %w", err)
	}

	var svcID uuid.UUID
	var svcSlug string
	err = conn.QueryRow(ctx, `
		SELECT id, slug
		FROM services
		WHERE organization_id = $1 AND project_id = $2 AND slug = $3
	`, orgID, projID, serviceRef).Scan(&svcID, &svcSlug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("service")
		}
		return nil, fmt.Errorf("resolve service: %w", err)
	}

	return &ResolvedTarget{
		OrganizationID:  orgID,
		ProjectID:       projID,
		ProjectSlug:     projSlug,
		ServiceID:       svcID,
		ServiceSlug:     svcSlug,
		EnvironmentID:   envID,
		EnvironmentSlug: envSlug,
	}, nil
}

func (r *postgresRepository) GetVersionVector(
	ctx context.Context,
	orgID, projectID, serviceID, envID uuid.UUID,
) (VersionVector, error) {
	conn := r.txManager.Conn(ctx)

	vv := VersionVector{
		ResourceVersions: make(map[string]int),
		SecretVersions:   make(map[string]int),
	}

	if err := conn.QueryRow(ctx, `
		SELECT COALESCE(MAX(current_version_number), 0)::int
		FROM config_items
		WHERE organization_id = $1
		  AND project_id = $2
		  AND service_id = $3
		  AND environment_id = $4
		  AND is_deleted = FALSE
	`, orgID, projectID, serviceID, envID).Scan(&vv.ConfigVersion); err != nil {
		return VersionVector{}, fmt.Errorf("query config version: %w", err)
	}

	resRows, err := conn.Query(ctx, `
		SELECT r.slug, r.version
		FROM service_resource_bindings srb
		JOIN resources r ON r.id = srb.resource_id
		WHERE srb.organization_id = $1
		  AND srb.service_id = $2
		  AND srb.environment_id = $3
		ORDER BY r.slug ASC
	`, orgID, serviceID, envID)
	if err != nil {
		return VersionVector{}, fmt.Errorf("query bound resource versions: %w", err)
	}
	defer resRows.Close()

	for resRows.Next() {
		var slug string
		var version int
		if err := resRows.Scan(&slug, &version); err != nil {
			return VersionVector{}, fmt.Errorf("scan bound resource version: %w", err)
		}
		vv.ResourceVersions[slug] = version
	}
	if err := resRows.Err(); err != nil {
		return VersionVector{}, fmt.Errorf("iterate bound resource versions: %w", err)
	}

	secRows, err := conn.Query(ctx, `
		SELECT sr.ref_key, sr.version_hint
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
		ORDER BY sr.ref_key ASC
	`, orgID, projectID, serviceID, envID)
	if err != nil {
		return VersionVector{}, fmt.Errorf("query attached secret versions: %w", err)
	}
	defer secRows.Close()

	for secRows.Next() {
		var refKey string
		var versionHint int
		if err := secRows.Scan(&refKey, &versionHint); err != nil {
			return VersionVector{}, fmt.Errorf("scan attached secret version: %w", err)
		}
		vv.SecretVersions[refKey] = versionHint
	}
	if err := secRows.Err(); err != nil {
		return VersionVector{}, fmt.Errorf("iterate attached secret versions: %w", err)
	}

	return vv, nil
}

func (r *postgresRepository) ListActiveConfigs(
	ctx context.Context,
	orgID, projectID, serviceID, envID uuid.UUID,
) (map[string]string, error) {
	conn := r.txManager.Conn(ctx)

	rows, err := conn.Query(ctx, `
		SELECT ci.config_key, cv.config_value
		FROM config_items ci
		JOIN config_versions cv
		  ON cv.config_item_id = ci.id
		 AND cv.version_number = ci.current_version_number
		WHERE ci.organization_id = $1
		  AND ci.project_id = $2
		  AND ci.service_id = $3
		  AND ci.environment_id = $4
		  AND ci.is_deleted = FALSE
		ORDER BY ci.config_key ASC
	`, orgID, projectID, serviceID, envID)
	if err != nil {
		return nil, fmt.Errorf("query active config items: %w", err)
	}
	defer rows.Close()

	configs := make(map[string]string)
	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			return nil, fmt.Errorf("scan active config item: %w", err)
		}
		configs[key] = val
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active config items: %w", err)
	}

	return configs, nil
}

func (r *postgresRepository) ListBoundResources(
	ctx context.Context,
	orgID, serviceID, envID uuid.UUID,
) ([]ResourceBindingEnv, error) {
	conn := r.txManager.Conn(ctx)

	rows, err := conn.Query(ctx, `
		SELECT r.id, r.slug, r.resource_type, srb.access_mode, r.version, r.connection_metadata
		FROM service_resource_bindings srb
		JOIN resources r ON r.id = srb.resource_id
		WHERE srb.organization_id = $1
		  AND srb.service_id = $2
		  AND srb.environment_id = $3
		ORDER BY r.slug ASC
	`, orgID, serviceID, envID)
	if err != nil {
		return nil, fmt.Errorf("query bound resources: %w", err)
	}
	defer rows.Close()

	var bindings []ResourceBindingEnv
	for rows.Next() {
		var item ResourceBindingEnv
		var metaBytes []byte
		if err := rows.Scan(
			&item.ResourceID,
			&item.Slug,
			&item.ResourceType,
			&item.AccessMode,
			&item.Version,
			&metaBytes,
		); err != nil {
			return nil, fmt.Errorf("scan bound resource: %w", err)
		}

		item.ConnectionMetadata = make(map[string]any)
		if len(metaBytes) > 0 {
			if err := json.Unmarshal(metaBytes, &item.ConnectionMetadata); err != nil {
				return nil, fmt.Errorf("unmarshal connection metadata: %w", err)
			}
		}

		bindings = append(bindings, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate bound resources: %w", err)
	}

	return bindings, nil
}

func (r *postgresRepository) ListAttachedSecretRefs(
	ctx context.Context,
	orgID, projectID, serviceID, envID uuid.UUID,
) ([]AttachedSecretRef, error) {
	conn := r.txManager.Conn(ctx)

	rows, err := conn.Query(ctx, `
		SELECT sr.id, sr.resource_id, sr.service_id, sr.ref_key,
		       sr.provider_type, sr.engine_type, sr.secret_uri, sr.version_hint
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
		ORDER BY sr.ref_key ASC
	`, orgID, projectID, serviceID, envID)
	if err != nil {
		return nil, fmt.Errorf("query attached secret refs: %w", err)
	}
	defer rows.Close()

	var refs []AttachedSecretRef
	for rows.Next() {
		var item AttachedSecretRef
		if err := rows.Scan(
			&item.ID,
			&item.ResourceID,
			&item.ServiceID,
			&item.RefKey,
			&item.ProviderType,
			&item.EngineType,
			&item.SecretURI,
			&item.VersionHint,
		); err != nil {
			return nil, fmt.Errorf("scan attached secret ref: %w", err)
		}
		refs = append(refs, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate attached secret refs: %w", err)
	}

	return refs, nil
}
