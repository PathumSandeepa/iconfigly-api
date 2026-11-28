package change

import (
	"context"

	"github.com/google/uuid"
)

type ChangeRequestRepository interface {
	Create(ctx context.Context, cr *ChangeRequest) error
	GetByID(ctx context.Context, orgID, projectID, changeID uuid.UUID) (*ChangeRequest, error)
	GetByIdempotencyKey(ctx context.Context, orgID uuid.UUID, idempotencyKey string) (*ChangeRequest, error)
	List(ctx context.Context, orgID, projectID uuid.UUID, filter ListFilter) ([]*ChangeRequest, error)
	Update(ctx context.Context, cr *ChangeRequest) error
}

// OutboxEventInput represents a durable domain event queued inside the same database transaction.
type OutboxEventInput struct {
	OrganizationID uuid.UUID
	ProjectID      *uuid.UUID
	EnvironmentID  *uuid.UUID
	EventType      string
	Payload        map[string]any
}

// OutboxEnqueuer writes domain events atomically to the transactional outbox.
type OutboxEnqueuer interface {
	Enqueue(ctx context.Context, event OutboxEventInput) error
}
