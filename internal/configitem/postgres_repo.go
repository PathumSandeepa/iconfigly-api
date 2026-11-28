package configitem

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

// NewPostgresRepository creates a PostgreSQL-backed ConfigRepository.
func NewPostgresRepository(txManager *database.TxManager) ConfigRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) ListByServiceAndEnv(
	ctx context.Context,
	orgID, projectID, serviceID, envID uuid.UUID,
) ([]*ConfigItem, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT ci.id, ci.organization_id, ci.project_id, ci.environment_id, ci.service_id,
		       ci.config_key, ci.value_type, ci.description, ci.current_version_number,
		       cv.config_value, ci.is_deleted, ci.created_at, ci.updated_at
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
	`

	rows, err := conn.Query(ctx, query, orgID, projectID, serviceID, envID)
	if err != nil {
		return nil, fmt.Errorf("query config items: %w", err)
	}
	defer rows.Close()

	var items []*ConfigItem
	for rows.Next() {
		item, err := scanConfigItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate config items: %w", err)
	}

	return items, nil
}

func (r *postgresRepository) GetByID(
	ctx context.Context,
	orgID, projectID, configItemID uuid.UUID,
) (*ConfigItem, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT ci.id, ci.organization_id, ci.project_id, ci.environment_id, ci.service_id,
		       ci.config_key, ci.value_type, ci.description, ci.current_version_number,
		       cv.config_value, ci.is_deleted, ci.created_at, ci.updated_at
		FROM config_items ci
		JOIN config_versions cv
		  ON cv.config_item_id = ci.id
		 AND cv.version_number = ci.current_version_number
		WHERE ci.organization_id = $1
		  AND ci.project_id = $2
		  AND ci.id = $3
	`

	return scanConfigItem(conn.QueryRow(ctx, query, orgID, projectID, configItemID))
}

func (r *postgresRepository) GetByKey(
	ctx context.Context,
	orgID, projectID, serviceID, envID uuid.UUID,
	key ConfigKey,
) (*ConfigItem, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT ci.id, ci.organization_id, ci.project_id, ci.environment_id, ci.service_id,
		       ci.config_key, ci.value_type, ci.description, ci.current_version_number,
		       cv.config_value, ci.is_deleted, ci.created_at, ci.updated_at
		FROM config_items ci
		JOIN config_versions cv
		  ON cv.config_item_id = ci.id
		 AND cv.version_number = ci.current_version_number
		WHERE ci.organization_id = $1
		  AND ci.project_id = $2
		  AND ci.service_id = $3
		  AND ci.environment_id = $4
		  AND ci.config_key = $5
	`

	return scanConfigItem(conn.QueryRow(ctx, query, orgID, projectID, serviceID, envID, key.String()))
}

func (r *postgresRepository) UpsertItemAndAppendVersion(
	ctx context.Context,
	item *ConfigItem,
	ver *ConfigVersion,
) error {
	conn := r.txManager.Conn(ctx)

	if item.ID == uuid.Nil {
		item.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = now
	}

	if ver.ID == uuid.Nil {
		ver.ID = uuid.Must(uuid.NewV7())
	}
	if ver.CreatedAt.IsZero() {
		ver.CreatedAt = now
	}
	ver.ConfigItemID = item.ID
	ver.OrganizationID = item.OrganizationID

	upsertQuery := `
		INSERT INTO config_items (
			id, organization_id, project_id, environment_id, service_id,
			config_key, value_type, description, current_version_number,
			is_deleted, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (environment_id, service_id, config_key)
		DO UPDATE SET
			value_type = EXCLUDED.value_type,
			description = EXCLUDED.description,
			current_version_number = EXCLUDED.current_version_number,
			is_deleted = EXCLUDED.is_deleted,
			updated_at = EXCLUDED.updated_at
		RETURNING id
	`

	var persistedID uuid.UUID
	err := conn.QueryRow(ctx, upsertQuery,
		item.ID,
		item.OrganizationID,
		item.ProjectID,
		item.EnvironmentID,
		item.ServiceID,
		item.Key.String(),
		string(item.ValueType),
		item.Description,
		item.CurrentVersionNumber,
		item.IsDeleted,
		item.CreatedAt,
		item.UpdatedAt,
	).Scan(&persistedID)
	if err != nil {
		return mapPGConfigError("upsert config item", err)
	}
	item.ID = persistedID
	ver.ConfigItemID = persistedID

	insertVerQuery := `
		INSERT INTO config_versions (
			id, organization_id, config_item_id, version_number,
			config_value, change_request_id, rollback_from_version,
			created_by, reason, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	if _, err := conn.Exec(ctx, insertVerQuery,
		ver.ID,
		ver.OrganizationID,
		ver.ConfigItemID,
		ver.VersionNumber,
		ver.ConfigValue,
		ver.ChangeRequestID,
		ver.RollbackFromVersion,
		ver.CreatedBy,
		ver.Reason,
		ver.CreatedAt,
	); err != nil {
		return mapPGConfigError("insert config version", err)
	}

	return nil
}

func (r *postgresRepository) ListVersionHistory(
	ctx context.Context,
	orgID, configItemID uuid.UUID,
) ([]*ConfigVersion, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, config_item_id, version_number,
		       config_value, change_request_id, rollback_from_version,
		       created_by, reason, created_at
		FROM config_versions
		WHERE organization_id = $1 AND config_item_id = $2
		ORDER BY version_number DESC
	`

	rows, err := conn.Query(ctx, query, orgID, configItemID)
	if err != nil {
		return nil, fmt.Errorf("query config version history: %w", err)
	}
	defer rows.Close()

	var versions []*ConfigVersion
	for rows.Next() {
		v, err := scanConfigVersion(rows)
		if err != nil {
			return nil, err
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate config versions: %w", err)
	}

	return versions, nil
}

func (r *postgresRepository) GetVersion(
	ctx context.Context,
	orgID, configItemID uuid.UUID,
	versionNumber int,
) (*ConfigVersion, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, config_item_id, version_number,
		       config_value, change_request_id, rollback_from_version,
		       created_by, reason, created_at
		FROM config_versions
		WHERE organization_id = $1 AND config_item_id = $2 AND version_number = $3
	`

	return scanConfigVersion(conn.QueryRow(ctx, query, orgID, configItemID, versionNumber))
}

func scanConfigItem(row pgx.Row) (*ConfigItem, error) {
	var item ConfigItem
	var rawKey string
	var rawType string

	err := row.Scan(
		&item.ID,
		&item.OrganizationID,
		&item.ProjectID,
		&item.EnvironmentID,
		&item.ServiceID,
		&rawKey,
		&rawType,
		&item.Description,
		&item.CurrentVersionNumber,
		&item.CurrentValue,
		&item.IsDeleted,
		&item.CreatedAt,
		&item.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("config item")
		}
		return nil, fmt.Errorf("scan config item: %w", err)
	}

	item.Key = ConfigKey(rawKey)
	item.ValueType = ValueType(rawType)
	return &item, nil
}

func scanConfigVersion(row pgx.Row) (*ConfigVersion, error) {
	var ver ConfigVersion

	err := row.Scan(
		&ver.ID,
		&ver.OrganizationID,
		&ver.ConfigItemID,
		&ver.VersionNumber,
		&ver.ConfigValue,
		&ver.ChangeRequestID,
		&ver.RollbackFromVersion,
		&ver.CreatedBy,
		&ver.Reason,
		&ver.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("config version")
		}
		return nil, fmt.Errorf("scan config version: %w", err)
	}

	return &ver, nil
}

func mapPGConfigError(action string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return apperror.Conflict("configuration key or version conflict")
	}
	return fmt.Errorf("%s: %w", action, err)
}
