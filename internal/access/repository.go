package access

import (
	"context"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/google/uuid"
)

type AccessRepository interface {
	Create(ctx context.Context, binding *RoleBinding) error
	GetByID(ctx context.Context, orgID uuid.UUID, id uuid.UUID) (*RoleBinding, error)
	Delete(ctx context.Context, orgID uuid.UUID, id uuid.UUID) error
	ListByProject(ctx context.Context, orgID uuid.UUID, projectID uuid.UUID) ([]*RoleBinding, error)
	ListByScope(ctx context.Context, orgID uuid.UUID, scopeType ScopeType, scopeID uuid.UUID) ([]*RoleBinding, error)
	FindActiveBindingsForActor(ctx context.Context, orgID uuid.UUID, userID uuid.UUID, teamIDs []uuid.UUID, scopes []ScopeRef, now time.Time) ([]*RoleBinding, error)
	FindActiveBindingsForScopes(ctx context.Context, orgID uuid.UUID, scopes []ScopeRef, now time.Time) ([]*RoleBinding, error)
}

type ListAccessRequestsFilter struct {
	EnvironmentID      *uuid.UUID
	Status             *AccessRequestStatus
	PostIncidentStatus *PostIncidentStatus
	BreakGlassOnly     bool
}

// AccessRequestRepository persists and queries time-boxed temporary access requests.
type AccessRequestRepository interface {
	CreateRequest(ctx context.Context, req *AccessRequest) error
	GetRequestByID(ctx context.Context, orgID, projectID, requestID uuid.UUID) (*AccessRequest, error)
	ListRequestsByProject(ctx context.Context, orgID, projectID uuid.UUID, filter ListAccessRequestsFilter) ([]*AccessRequest, error)
	UpdateRequest(ctx context.Context, req *AccessRequest) error
	FindOverdueActiveRequests(ctx context.Context, now time.Time, limit int) ([]*AccessRequest, error)
}

// OutboxEventInput represents a durable event emitted inside the access transaction.
type OutboxEventInput struct {
	OrganizationID uuid.UUID
	ProjectID      *uuid.UUID
	EnvironmentID  *uuid.UUID
	EventType      string
	Payload        map[string]any
}

// OutboxEnqueuer writes temporary access lifecycle events to the transactional outbox.
type OutboxEnqueuer interface {
	Enqueue(ctx context.Context, event OutboxEventInput) error
}

// DynamicLeaseStore persists and queries dynamic OpenBao credential leases for access governance.
type DynamicLeaseStore interface {
	FindDynamicSecretRefsForResource(ctx context.Context, orgID, projectID, envID, resourceID uuid.UUID) ([]DynamicSecretRefInfo, error)
	CreateSecretLease(ctx context.Context, lease *SecretLeaseRecord) error
	ListActiveLeasesByAccessRequest(ctx context.Context, orgID, accessRequestID uuid.UUID) ([]*SecretLeaseRecord, error)
	ListLeasesNeedingRevocation(ctx context.Context, now time.Time, limit int) ([]*SecretLeaseRecord, error)
	MarkSecretLeaseRevoked(ctx context.Context, leaseID uuid.UUID, finalStatus string, revokedAt time.Time) error
	MarkSecretLeaseRevocationFailed(ctx context.Context, leaseID uuid.UUID, errMsg string) error
}

// BreakGlassRepository provides rate-limit and audit-window queries for Break-Glass governance.
type BreakGlassRepository interface {
	CountRecentBreakGlassByUser(ctx context.Context, orgID, userID uuid.UUID, since time.Time) (int, error)
	ListAuditEntriesInWindow(ctx context.Context, orgID, actorUserID uuid.UUID, from, to time.Time) ([]*audit.AuditEntry, error)
}
