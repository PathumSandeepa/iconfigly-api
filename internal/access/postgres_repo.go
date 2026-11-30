package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type postgresRepository struct {
	txManager *database.TxManager
}

func NewPostgresRepository(txManager *database.TxManager) AccessRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) Create(ctx context.Context, binding *RoleBinding) error {
	conn := r.txManager.Conn(ctx)

	if binding.ID == uuid.Nil {
		binding.ID = uuid.Must(uuid.NewV7())
	}
	if binding.CreatedAt.IsZero() {
		binding.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	}

	query := `
		INSERT INTO role_bindings (
			id, organization_id, subject_type, subject_id,
			role_name, scope_type, scope_id, granted_by,
			expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err := conn.Exec(ctx, query,
		binding.ID,
		binding.OrganizationID,
		binding.SubjectType,
		binding.SubjectID,
		binding.RoleName,
		binding.ScopeType,
		binding.ScopeID,
		binding.GrantedBy,
		binding.ExpiresAt,
		binding.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return apperror.Conflict("role binding already exists for this subject, role, and scope")
		}
		return fmt.Errorf("insert role binding: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetByID(ctx context.Context, orgID uuid.UUID, id uuid.UUID) (*RoleBinding, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, subject_type, subject_id,
		       role_name, scope_type, scope_id, granted_by,
		       expires_at, created_at
		FROM role_bindings
		WHERE organization_id = $1 AND id = $2
	`
	binding, err := scanRoleBinding(conn.QueryRow(ctx, query, orgID, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("role binding")
		}
		return nil, fmt.Errorf("get role binding by id: %w", err)
	}

	return binding, nil
}

func (r *postgresRepository) Delete(ctx context.Context, orgID uuid.UUID, id uuid.UUID) error {
	conn := r.txManager.Conn(ctx)

	query := `DELETE FROM role_bindings WHERE organization_id = $1 AND id = $2`
	tag, err := conn.Exec(ctx, query, orgID, id)
	if err != nil {
		return fmt.Errorf("delete role binding: %w", err)
	}

	if tag.RowsAffected() == 0 {
		return apperror.NotFound("role binding")
	}

	return nil
}

func (r *postgresRepository) ListByProject(ctx context.Context, orgID uuid.UUID, projectID uuid.UUID) ([]*RoleBinding, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, subject_type, subject_id,
		       role_name, scope_type, scope_id, granted_by,
		       expires_at, created_at
		FROM role_bindings
		WHERE organization_id = $1
		  AND (
		    (scope_type = 'PROJECT' AND scope_id = $2)
		    OR scope_id IN (SELECT id FROM environments WHERE project_id = $2)
		    OR scope_id IN (SELECT id FROM services WHERE project_id = $2)
		    OR scope_id IN (SELECT id FROM resources WHERE project_id = $2)
		  )
		ORDER BY created_at DESC
	`
	rows, err := conn.Query(ctx, query, orgID, projectID)
	if err != nil {
		return nil, fmt.Errorf("list role bindings by project: %w", err)
	}
	defer rows.Close()

	var result []*RoleBinding
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role bindings: %w", err)
	}

	return result, nil
}

func (r *postgresRepository) ListByScope(ctx context.Context, orgID uuid.UUID, scopeType ScopeType, scopeID uuid.UUID) ([]*RoleBinding, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, subject_type, subject_id,
		       role_name, scope_type, scope_id, granted_by,
		       expires_at, created_at
		FROM role_bindings
		WHERE organization_id = $1 AND scope_type = $2 AND scope_id = $3
		ORDER BY created_at DESC
	`
	rows, err := conn.Query(ctx, query, orgID, scopeType, scopeID)
	if err != nil {
		return nil, fmt.Errorf("list role bindings by scope: %w", err)
	}
	defer rows.Close()

	var result []*RoleBinding
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role bindings: %w", err)
	}

	return result, nil
}

func (r *postgresRepository) FindActiveBindingsForActor(
	ctx context.Context,
	orgID uuid.UUID,
	userID uuid.UUID,
	teamIDs []uuid.UUID,
	scopes []ScopeRef,
	now time.Time,
) ([]*RoleBinding, error) {
	if len(scopes) == 0 {
		return nil, nil
	}

	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, subject_type, subject_id,
		       role_name, scope_type, scope_id, granted_by,
		       expires_at, created_at
		FROM role_bindings
		WHERE organization_id = $1
		  AND (expires_at IS NULL OR expires_at > $2)
	`
	args := []any{orgID, now}
	argIdx := 3

	if len(teamIDs) > 0 {
		query += fmt.Sprintf(" AND ((subject_type = 'USER' AND subject_id = $%d) OR (subject_type = 'TEAM' AND subject_id = ANY($%d)))", argIdx, argIdx+1)
		args = append(args, userID, teamIDs)
		argIdx += 2
	} else {
		query += fmt.Sprintf(" AND (subject_type = 'USER' AND subject_id = $%d)", argIdx)
		args = append(args, userID)
		argIdx++
	}

	scopeClauses := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		scopeClauses = append(scopeClauses, fmt.Sprintf("(scope_type = $%d AND scope_id = $%d)", argIdx, argIdx+1))
		args = append(args, sc.Type, sc.ID)
		argIdx += 2
	}
	query += " AND (" + strings.Join(scopeClauses, " OR ") + ") ORDER BY created_at DESC"

	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("find active bindings for actor: %w", err)
	}
	defer rows.Close()

	var result []*RoleBinding
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active role bindings: %w", err)
	}

	return result, nil
}

func (r *postgresRepository) FindActiveBindingsForScopes(
	ctx context.Context,
	orgID uuid.UUID,
	scopes []ScopeRef,
	now time.Time,
) ([]*RoleBinding, error) {
	if len(scopes) == 0 {
		return nil, nil
	}

	conn := r.txManager.Conn(ctx)

	query := `
		SELECT id, organization_id, subject_type, subject_id,
		       role_name, scope_type, scope_id, granted_by,
		       expires_at, created_at
		FROM role_bindings
		WHERE organization_id = $1
		  AND (expires_at IS NULL OR expires_at > $2)
	`
	args := []any{orgID, now}
	argIdx := 3

	scopeClauses := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		scopeClauses = append(scopeClauses, fmt.Sprintf("(scope_type = $%d AND scope_id = $%d)", argIdx, argIdx+1))
		args = append(args, sc.Type, sc.ID)
		argIdx += 2
	}
	query += " AND (" + strings.Join(scopeClauses, " OR ") + ") ORDER BY created_at DESC"

	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("find active bindings for scopes: %w", err)
	}
	defer rows.Close()

	var result []*RoleBinding
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active role bindings: %w", err)
	}

	return result, nil
}

func scanRoleBinding(scanner pgx.Row) (*RoleBinding, error) {
	var b RoleBinding
	err := scanner.Scan(
		&b.ID,
		&b.OrganizationID,
		&b.SubjectType,
		&b.SubjectID,
		&b.RoleName,
		&b.ScopeType,
		&b.ScopeID,
		&b.GrantedBy,
		&b.ExpiresAt,
		&b.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// NewPostgresAccessRequestRepository creates a PostgreSQL-backed AccessRequestRepository.
func NewPostgresAccessRequestRepository(txManager *database.TxManager) AccessRequestRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) CreateRequest(ctx context.Context, req *AccessRequest) error {
	conn := r.txManager.Conn(ctx)

	if req.ID == uuid.Nil {
		req.ID = uuid.Must(uuid.NewV7())
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if req.CreatedAt.IsZero() {
		req.CreatedAt = now
	}
	if req.UpdatedAt.IsZero() {
		req.UpdatedAt = now
	}

	if req.PostIncidentStatus == "" {
		req.PostIncidentStatus = PostIncidentNotRequired
	}

	query := `
		INSERT INTO access_requests (
			id, organization_id, project_id, environment_id, requester_user_id,
			scope_type, scope_id, requested_role, duration_minutes, reason,
			status, reviewed_by, review_comment, reviewed_at,
			role_binding_id, secret_lease_id,
			is_break_glass, incident_ticket_id, post_incident_status,
			post_incident_notes, post_incident_reviewed_by, post_incident_reviewed_at,
			expires_at, revoked_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12, $13, $14,
			$15, $16,
			$17, $18, $19,
			$20, $21, $22,
			$23, $24, $25, $26
		)
	`

	_, err := conn.Exec(ctx, query,
		req.ID, req.OrganizationID, req.ProjectID, req.EnvironmentID, req.RequesterUserID,
		string(req.ScopeType), req.ScopeID, string(req.RequestedRole), req.DurationMinutes, req.Reason,
		string(req.Status), req.ReviewedBy, req.ReviewComment, req.ReviewedAt,
		req.RoleBindingID, req.SecretLeaseID,
		req.IsBreakGlass, req.IncidentTicketID, string(req.PostIncidentStatus),
		req.PostIncidentNotes, req.PostIncidentReviewedBy, req.PostIncidentReviewedAt,
		req.ExpiresAt, req.RevokedAt, req.CreatedAt, req.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert access request: %w", err)
	}

	return nil
}

func (r *postgresRepository) GetRequestByID(ctx context.Context, orgID, projectID, requestID uuid.UUID) (*AccessRequest, error) {
	conn := r.txManager.Conn(ctx)

	query := accessRequestSelectCols + `
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`
	req, err := scanAccessRequest(conn.QueryRow(ctx, query, orgID, projectID, requestID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("access request")
		}
		return nil, fmt.Errorf("get access request by id: %w", err)
	}

	return req, nil
}

func (r *postgresRepository) ListRequestsByProject(
	ctx context.Context,
	orgID, projectID uuid.UUID,
	filter ListAccessRequestsFilter,
) ([]*AccessRequest, error) {
	conn := r.txManager.Conn(ctx)

	query := accessRequestSelectCols + `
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
	if filter.PostIncidentStatus != nil {
		query += fmt.Sprintf(" AND post_incident_status = $%d", argIdx)
		args = append(args, string(*filter.PostIncidentStatus))
		argIdx++
	}
	if filter.BreakGlassOnly {
		query += " AND is_break_glass = TRUE"
	}

	query += " ORDER BY created_at DESC"

	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list access requests: %w", err)
	}
	defer rows.Close()

	var result []*AccessRequest
	for rows.Next() {
		req, err := scanAccessRequest(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, req)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate access requests: %w", err)
	}

	return result, nil
}

func (r *postgresRepository) UpdateRequest(ctx context.Context, req *AccessRequest) error {
	conn := r.txManager.Conn(ctx)
	req.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
	if req.PostIncidentStatus == "" {
		req.PostIncidentStatus = PostIncidentNotRequired
	}

	query := `
		UPDATE access_requests
		SET status = $3,
		    reviewed_by = $4,
		    review_comment = $5,
		    reviewed_at = $6,
		    role_binding_id = $7,
		    secret_lease_id = $8,
		    post_incident_status = $9,
		    post_incident_notes = $10,
		    post_incident_reviewed_by = $11,
		    post_incident_reviewed_at = $12,
		    expires_at = $13,
		    revoked_at = $14,
		    updated_at = $15
		WHERE organization_id = $1 AND id = $2
	`
	tag, err := conn.Exec(ctx, query,
		req.OrganizationID,
		req.ID,
		string(req.Status),
		req.ReviewedBy,
		req.ReviewComment,
		req.ReviewedAt,
		req.RoleBindingID,
		req.SecretLeaseID,
		string(req.PostIncidentStatus),
		req.PostIncidentNotes,
		req.PostIncidentReviewedBy,
		req.PostIncidentReviewedAt,
		req.ExpiresAt,
		req.RevokedAt,
		req.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("update access request: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperror.NotFound("access request")
	}

	return nil
}

func (r *postgresRepository) FindOverdueActiveRequests(ctx context.Context, now time.Time, limit int) ([]*AccessRequest, error) {
	if limit <= 0 {
		limit = 100
	}

	conn := r.txManager.Conn(ctx)
	query := accessRequestSelectCols + `
		WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= $1
		ORDER BY expires_at ASC
		LIMIT $2
		FOR UPDATE SKIP LOCKED
	`

	rows, err := conn.Query(ctx, query, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("find overdue active access requests: %w", err)
	}
	defer rows.Close()

	var result []*AccessRequest
	for rows.Next() {
		req, err := scanAccessRequest(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, req)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate overdue access requests: %w", err)
	}

	return result, nil
}

const accessRequestSelectCols = `
	SELECT id, organization_id, project_id, environment_id, requester_user_id,
	       scope_type, scope_id, requested_role, duration_minutes, reason,
	       status, reviewed_by, review_comment, reviewed_at,
	       role_binding_id, secret_lease_id,
	       is_break_glass, incident_ticket_id, post_incident_status,
	       post_incident_notes, post_incident_reviewed_by, post_incident_reviewed_at,
	       expires_at, revoked_at, created_at, updated_at
	FROM access_requests
`

func scanAccessRequest(scanner pgx.Row) (*AccessRequest, error) {
	var req AccessRequest
	var rawScopeType, rawRole, rawStatus, rawPostStatus string

	err := scanner.Scan(
		&req.ID, &req.OrganizationID, &req.ProjectID, &req.EnvironmentID, &req.RequesterUserID,
		&rawScopeType, &req.ScopeID, &rawRole, &req.DurationMinutes, &req.Reason,
		&rawStatus, &req.ReviewedBy, &req.ReviewComment, &req.ReviewedAt,
		&req.RoleBindingID, &req.SecretLeaseID,
		&req.IsBreakGlass, &req.IncidentTicketID, &rawPostStatus,
		&req.PostIncidentNotes, &req.PostIncidentReviewedBy, &req.PostIncidentReviewedAt,
		&req.ExpiresAt, &req.RevokedAt, &req.CreatedAt, &req.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	req.ScopeType = ScopeType(rawScopeType)
	req.RequestedRole = RoleName(rawRole)
	req.Status = AccessRequestStatus(rawStatus)
	req.PostIncidentStatus = PostIncidentStatus(rawPostStatus)
	return &req, nil
}

type postgresOutboxEnqueuer struct {
	txManager *database.TxManager
}

// NewPostgresOutboxEnqueuer writes access request lifecycle events to outbox_events.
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

// NewPostgresDynamicLeaseStore creates a PostgreSQL-backed DynamicLeaseStore.
func NewPostgresDynamicLeaseStore(txManager *database.TxManager) DynamicLeaseStore {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) FindDynamicSecretRefsForResource(
	ctx context.Context,
	orgID, projectID, envID, resourceID uuid.UUID,
) ([]DynamicSecretRefInfo, error) {
	conn := r.txManager.Conn(ctx)

	query := `
		SELECT sr.id, sr.provider_type, sr.secret_uri, sr.dynamic_role_name,
		       sr.max_lease_ttl_seconds, r.connection_metadata
		FROM secret_refs sr
		JOIN resources r ON r.id = sr.resource_id
		WHERE sr.organization_id = $1
		  AND sr.project_id = $2
		  AND sr.environment_id = $3
		  AND sr.resource_id = $4
		  AND sr.engine_type = 'DATABASE_DYNAMIC'
		ORDER BY sr.created_at ASC
	`

	rows, err := conn.Query(ctx, query, orgID, projectID, envID, resourceID)
	if err != nil {
		return nil, fmt.Errorf("find dynamic secret refs for resource: %w", err)
	}
	defer rows.Close()

	var refs []DynamicSecretRefInfo
	for rows.Next() {
		var info DynamicSecretRefInfo
		var metaBytes []byte
		if err := rows.Scan(
			&info.ID,
			&info.ProviderType,
			&info.SecretURI,
			&info.DynamicRoleName,
			&info.MaxLeaseTTLSeconds,
			&metaBytes,
		); err != nil {
			return nil, fmt.Errorf("scan dynamic secret ref: %w", err)
		}

		info.ResourceHost = "localhost"
		info.ResourcePort = 5432
		info.ResourceDatabase = "iconfigly"
		if len(metaBytes) > 0 {
			var meta struct {
				Host     string `json:"host"`
				Port     int    `json:"port"`
				Database string `json:"database"`
			}
			if err := json.Unmarshal(metaBytes, &meta); err == nil {
				if strings.TrimSpace(meta.Host) != "" {
					info.ResourceHost = strings.TrimSpace(meta.Host)
				}
				if meta.Port > 0 {
					info.ResourcePort = meta.Port
				}
				if strings.TrimSpace(meta.Database) != "" {
					info.ResourceDatabase = strings.TrimSpace(meta.Database)
				}
			}
		}

		refs = append(refs, info)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate dynamic secret refs: %w", err)
	}

	return refs, nil
}

func (r *postgresRepository) CreateSecretLease(ctx context.Context, lease *SecretLeaseRecord) error {
	conn := r.txManager.Conn(ctx)

	if lease.ID == uuid.Nil {
		lease.ID = uuid.Must(uuid.NewV7())
	}
	if lease.IssuedAt.IsZero() {
		lease.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	}
	if lease.Status == "" {
		lease.Status = "ACTIVE"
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

	if _, err := conn.Exec(ctx, query,
		lease.ID,
		lease.OrganizationID,
		lease.ProjectID,
		lease.EnvironmentID,
		lease.AccessRequestID,
		lease.SecretRefID,
		lease.UserID,
		lease.ProviderType,
		lease.OpenBaoLeaseID,
		lease.EphemeralUsername,
		lease.LeaseTTLSeconds,
		lease.Status,
		lease.RevocationAttempts,
		lease.LastError,
		lease.IssuedAt,
		lease.ExpiresAt,
		lease.RevokedAt,
	); err != nil {
		return fmt.Errorf("insert secret lease: %w", err)
	}

	return nil
}

const secretLeaseSelectCols = `
	SELECT id, organization_id, project_id, environment_id,
	       access_request_id, secret_ref_id, user_id, provider_type,
	       openbao_lease_id, ephemeral_username, lease_ttl_seconds,
	       status, revocation_attempts, last_error,
	       issued_at, expires_at, revoked_at
	FROM secret_leases
`

func (r *postgresRepository) ListActiveLeasesByAccessRequest(ctx context.Context, orgID, accessRequestID uuid.UUID) ([]*SecretLeaseRecord, error) {
	conn := r.txManager.Conn(ctx)
	query := secretLeaseSelectCols + `
		WHERE organization_id = $1 AND access_request_id = $2 AND status = 'ACTIVE'
		ORDER BY issued_at ASC
	`
	return querySecretLeaseRecords(ctx, conn, query, orgID, accessRequestID)
}

func (r *postgresRepository) ListLeasesNeedingRevocation(ctx context.Context, now time.Time, limit int) ([]*SecretLeaseRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	conn := r.txManager.Conn(ctx)
	query := secretLeaseSelectCols + `
		WHERE status = 'REVOCATION_FAILED'
		   OR (status = 'ACTIVE' AND expires_at <= $1)
		ORDER BY expires_at ASC
		LIMIT $2
	`
	return querySecretLeaseRecords(ctx, conn, query, now.UTC(), limit)
}

func (r *postgresRepository) MarkSecretLeaseRevoked(ctx context.Context, leaseID uuid.UUID, finalStatus string, revokedAt time.Time) error {
	conn := r.txManager.Conn(ctx)
	ts := revokedAt.UTC().Truncate(time.Microsecond)

	tag, err := conn.Exec(ctx, `
		UPDATE secret_leases
		SET status = $2, revoked_at = $3, last_error = ''
		WHERE id = $1
	`, leaseID, finalStatus, ts)
	if err != nil {
		return fmt.Errorf("mark secret lease revoked: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperror.NotFound("secret lease")
	}
	return nil
}

func (r *postgresRepository) MarkSecretLeaseRevocationFailed(ctx context.Context, leaseID uuid.UUID, errMsg string) error {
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

func querySecretLeaseRecords(ctx context.Context, conn database.DBTX, query string, args ...any) ([]*SecretLeaseRecord, error) {
	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query secret lease records: %w", err)
	}
	defer rows.Close()

	var leases []*SecretLeaseRecord
	for rows.Next() {
		var l SecretLeaseRecord
		if err := rows.Scan(
			&l.ID,
			&l.OrganizationID,
			&l.ProjectID,
			&l.EnvironmentID,
			&l.AccessRequestID,
			&l.SecretRefID,
			&l.UserID,
			&l.ProviderType,
			&l.OpenBaoLeaseID,
			&l.EphemeralUsername,
			&l.LeaseTTLSeconds,
			&l.Status,
			&l.RevocationAttempts,
			&l.LastError,
			&l.IssuedAt,
			&l.ExpiresAt,
			&l.RevokedAt,
		); err != nil {
			return nil, fmt.Errorf("scan secret lease record: %w", err)
		}
		leases = append(leases, &l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate secret lease records: %w", err)
	}
	return leases, nil
}

// NewPostgresBreakGlassRepository creates a PostgreSQL-backed BreakGlassRepository.
func NewPostgresBreakGlassRepository(txManager *database.TxManager) BreakGlassRepository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) CountRecentBreakGlassByUser(ctx context.Context, orgID, userID uuid.UUID, since time.Time) (int, error) {
	conn := r.txManager.Conn(ctx)
	var count int
	if err := conn.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM access_requests
		WHERE organization_id = $1
		  AND requester_user_id = $2
		  AND is_break_glass = TRUE
		  AND created_at >= $3
	`, orgID, userID, since.UTC()).Scan(&count); err != nil {
		return 0, fmt.Errorf("count recent break-glass requests: %w", err)
	}
	return count, nil
}

func (r *postgresRepository) ListAuditEntriesInWindow(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	from, to time.Time,
) ([]*audit.AuditEntry, error) {
	conn := r.txManager.Conn(ctx)
	rows, err := conn.Query(ctx, `
		SELECT id, organization_id, actor_user_id, actor_type,
		       action, target_type, target_id, environment_id,
		       metadata, ip_address, prev_hash, entry_hash, created_at
		FROM audit_logs
		WHERE organization_id = $1
		  AND actor_user_id = $2
		  AND created_at >= $3
		  AND created_at <= $4
		ORDER BY created_at ASC, id ASC
	`, orgID, actorUserID, from.UTC(), to.UTC())
	if err != nil {
		return nil, fmt.Errorf("list break-glass audit window: %w", err)
	}
	defer rows.Close()

	var entries []*audit.AuditEntry
	for rows.Next() {
		var entry audit.AuditEntry
		var metaBytes []byte
		if err := rows.Scan(
			&entry.ID,
			&entry.OrganizationID,
			&entry.ActorUserID,
			&entry.ActorType,
			&entry.Action,
			&entry.TargetType,
			&entry.TargetID,
			&entry.EnvironmentID,
			&metaBytes,
			&entry.IPAddress,
			&entry.PrevHash,
			&entry.EntryHash,
			&entry.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan break-glass audit entry: %w", err)
		}
		if len(metaBytes) > 0 {
			_ = json.Unmarshal(metaBytes, &entry.Metadata)
		}
		if entry.Metadata == nil {
			entry.Metadata = map[string]any{}
		}
		entries = append(entries, &entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate break-glass audit entries: %w", err)
	}

	return entries, nil
}
