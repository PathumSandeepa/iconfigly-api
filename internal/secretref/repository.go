package secretref

import (
	"context"
	"time"

	"github.com/google/uuid"
)

type SecretRefRepository interface {
	Create(ctx context.Context, ref *SecretRef) error
	GetByID(ctx context.Context, orgID, projectID, secretRefID uuid.UUID) (*SecretRef, error)
	List(ctx context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*SecretRef, error)
	UpdateRotation(ctx context.Context, orgID, secretRefID uuid.UUID, newVersion int, rotatedAt time.Time) (*SecretRef, error)
}

// SecretLeaseRepository persists and manages dynamic credential leases in secret_leases.
type SecretLeaseRepository interface {
	CreateLease(ctx context.Context, lease *SecretLease) error
	ListLeases(ctx context.Context, orgID, projectID uuid.UUID, filter LeaseListFilter) ([]*SecretLease, error)
	ListLeasesByAccessRequest(ctx context.Context, orgID, accessRequestID uuid.UUID) ([]*SecretLease, error)
	ListOverdueOrFailedLeases(ctx context.Context, now time.Time) ([]*SecretLease, error)
	MarkLeaseRevoked(ctx context.Context, leaseID uuid.UUID, finalStatus LeaseStatus, revokedAt time.Time) error
	MarkLeaseRevocationFailed(ctx context.Context, leaseID uuid.UUID, errMsg string) error
}
