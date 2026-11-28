package approval

import (
	"context"

	"github.com/google/uuid"
)

type ApprovalRepository interface {
	Create(ctx context.Context, decision *ApprovalDecision) error
	ListByChangeRequest(ctx context.Context, orgID, changeRequestID uuid.UUID) ([]*ApprovalDecision, error)
}
