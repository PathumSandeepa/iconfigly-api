package impact

import (
	"context"

	"github.com/google/uuid"
)

type ImpactGraphRepository interface {
	FindDirectBoundServices(ctx context.Context, orgID, projectID, envID, resourceID uuid.UUID) ([]AffectedServiceNode, error)
	FindTransitiveDependentServices(ctx context.Context, orgID, projectID, envID uuid.UUID, seedServiceIDs []uuid.UUID, maxDepth int) ([]AffectedServiceNode, error)
}
