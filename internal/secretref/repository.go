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
