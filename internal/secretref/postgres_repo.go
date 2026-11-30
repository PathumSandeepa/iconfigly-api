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

// NewPostgresLeaseRepository creates a PostgreSQL-backed SecretLeaseRepository.
func NewPostgresLeaseRepository(txManager *database.TxManager) SecretLeaseRepository {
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
	if ref.EngineType == "" {
		ref.EngineType = EngineKVV2
	}
	if ref.MaxLeaseTTLSeconds == 0 {
		ref.MaxLeaseTTLSeconds = defaultMaxLeaseTTLSecond
	}

	query := `
		INSERT INTO secret_refs (
			id, organization_id, project_id, environment_id,
			resource_id, service_id, ref_key, provider_type,
			engine_type, dynamic_role_name, max_lease_ttl_seconds,
			secret_uri, version_hint, rotation_interval_days,
			last_rotated_at, created_by, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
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
		string(ref.EngineType),
		ref.DynamicRoleName,
		ref.MaxLeaseTTLSeconds,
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

const secretRefColumns = `
	id, organization_id, project_id, environment_id,
	resource_id, service_id, ref_key, provider_type,
	engine_type, dynamic_role_name, max_lease_ttl_seconds,
	secret_uri, version_hint, rotation_interval_days,
	last_rotated_at, created_by, created_at, updated_at
`

func (r *postgresRepository) GetByID(ctx context.Context, orgID, projectID, secretRefID uuid.UUID) (*SecretRef, error) {
	conn := r.txManager.Conn(ctx)

	query := `SELECT ` + secretRefColumns + `
		FROM secret_refs
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`

	return scanSecretRef(conn.QueryRow(ctx, query, orgID, projectID, secretRefID))
}

func (r *postgresRepository) List(ctx context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*SecretRef, error) {
	conn := r.txManager.Conn(ctx)

	query := `SELECT ` + secretRefColumns + `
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
		RETURNING ` + secretRefColumns

	return scanSecretRef(conn.QueryRow(ctx, query, orgID, secretRefID, newVersion, ts))
}

func scanSecretRef(row pgx.Row) (*SecretRef, error) {
	var ref SecretRef
	var rawProvider string
	var rawEngine string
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
		&rawEngine,
		&ref.DynamicRoleName,
		&ref.MaxLeaseTTLSeconds,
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
	ref.EngineType = EngineType(rawEngine)
	ref.SecretURI = SecretURI(rawURI)
	return &ref, nil
}

const secretLeaseColumns = `
	id, organization_id, project_id, environment_id,
	access_request_id, secret_ref_id, user_id, provider_type,
	openbao_lease_id, ephemeral_username, lease_ttl_seconds,
	status, revocation_attempts, last_error,
	issued_at, expires_at, revoked_at
`

func (r *postgresRepository) CreateLease(ctx context.Context, lease *SecretLease) error {
	conn := r.txManager.Conn(ctx)

	if lease.ID == uuid.Nil {
		lease.ID = uuid.Must(uuid.NewV7())
	}
	if lease.IssuedAt.IsZero() {
		lease.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	}
	if lease.Status == "" {
		lease.Status = LeaseStatusActive
	}

	query := `
		INSERT INTO secret_leases (
			id, organization_id, project_id, environment_id,
			access_request_id, secret_ref_id, user_id, provider_type,
			openbao_lease_id, ephemeral_username, lease_ttl_seconds,
			status, revocation_attempts, last_error,
			issued_at, expires_at, revoked_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
	`

	_, err := conn.Exec(ctx, query,
		lease.ID,
		lease.OrganizationID,
		lease.ProjectID,
		lease.EnvironmentID,
		lease.AccessRequestID,
		lease.SecretRefID,
		lease.UserID,
		string(lease.ProviderType),
		lease.OpenBaoLeaseID,
		lease.EphemeralUsername,
		lease.LeaseTTLSeconds,
		string(lease.Status),
		lease.RevocationAttempts,
		lease.LastError,
		lease.IssuedAt,
		lease.ExpiresAt,
		lease.RevokedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return apperror.Conflict("secret lease with this OpenBao lease id already exists")
		}
		return fmt.Errorf("insert secret lease: %w", err)
	}

	return nil
}

func (r *postgresRepository) ListLeases(ctx context.Context, orgID, projectID uuid.UUID, filter LeaseListFilter) ([]*SecretLease, error) {
	conn := r.txManager.Conn(ctx)

	query := `SELECT ` + secretLeaseColumns + `
		FROM secret_leases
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
	if filter.AccessRequestID != nil {
		query += fmt.Sprintf(" AND access_request_id = $%d", argIdx)
		args = append(args, *filter.AccessRequestID)
		argIdx++
	}

	query += " ORDER BY issued_at DESC"
	return querySecretLeases(ctx, conn, query, args...)
}

func (r *postgresRepository) ListLeasesByAccessRequest(ctx context.Context, orgID, accessRequestID uuid.UUID) ([]*SecretLease, error) {
	conn := r.txManager.Conn(ctx)
	query := `SELECT ` + secretLeaseColumns + `
		FROM secret_leases
		WHERE organization_id = $1 AND access_request_id = $2
		ORDER BY issued_at DESC
	`
	return querySecretLeases(ctx, conn, query, orgID, accessRequestID)
}

func (r *postgresRepository) ListOverdueOrFailedLeases(ctx context.Context, now time.Time) ([]*SecretLease, error) {
	conn := r.txManager.Conn(ctx)
	query := `SELECT ` + secretLeaseColumns + `
		FROM secret_leases
		WHERE status = 'REVOCATION_FAILED'
		   OR (status = 'ACTIVE' AND expires_at <= $1)
		ORDER BY expires_at ASC
	`
	return querySecretLeases(ctx, conn, query, now.UTC())
}

func (r *postgresRepository) MarkLeaseRevoked(ctx context.Context, leaseID uuid.UUID, finalStatus LeaseStatus, revokedAt time.Time) error {
	conn := r.txManager.Conn(ctx)
	ts := revokedAt.UTC().Truncate(time.Microsecond)

	tag, err := conn.Exec(ctx, `
		UPDATE secret_leases
		SET status = $2, revoked_at = $3, last_error = ''
		WHERE id = $1
	`, leaseID, string(finalStatus), ts)
	if err != nil {
		return fmt.Errorf("mark secret lease revoked: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperror.NotFound("secret lease")
	}
	return nil
}

func (r *postgresRepository) MarkLeaseRevocationFailed(ctx context.Context, leaseID uuid.UUID, errMsg string) error {
	conn := r.txManager.Conn(ctx)

	tag, err := conn.Exec(ctx, `
		UPDATE secret_leases
		SET status = 'REVOCATION_FAILED',
		    revocation_attempts = revocation_attempts + 1,
		    last_error = $2
		WHERE id = $1
	`, leaseID, errMsg)
	if err != nil {
		return fmt.Errorf("mark secret lease revocation failed: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperror.NotFound("secret lease")
	}
	return nil
}

func querySecretLeases(ctx context.Context, conn database.DBTX, query string, args ...any) ([]*SecretLease, error) {
	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query secret leases: %w", err)
	}
	defer rows.Close()

	var leases []*SecretLease
	for rows.Next() {
		l, err := scanSecretLease(rows)
		if err != nil {
			return nil, err
		}
		leases = append(leases, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate secret leases: %w", err)
	}
	return leases, nil
}

func scanSecretLease(row pgx.Row) (*SecretLease, error) {
	var lease SecretLease
	var rawProvider string
	var rawStatus string

	err := row.Scan(
		&lease.ID,
		&lease.OrganizationID,
		&lease.ProjectID,
		&lease.EnvironmentID,
		&lease.AccessRequestID,
		&lease.SecretRefID,
		&lease.UserID,
		&rawProvider,
		&lease.OpenBaoLeaseID,
		&lease.EphemeralUsername,
		&lease.LeaseTTLSeconds,
		&rawStatus,
		&lease.RevocationAttempts,
		&lease.LastError,
		&lease.IssuedAt,
		&lease.ExpiresAt,
		&lease.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("secret lease")
		}
		return nil, fmt.Errorf("scan secret lease: %w", err)
	}

	lease.ProviderType = ProviderType(rawProvider)
	lease.Status = LeaseStatus(rawStatus)
	return &lease, nil
}
