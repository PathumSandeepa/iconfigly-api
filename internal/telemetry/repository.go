package telemetry

import (
	"context"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
	"github.com/google/uuid"
)

type ChangeScopeMeta struct {
	EnvironmentID uuid.UUID
	TargetType    string
	TargetID      uuid.UUID
}

type StaleHeartbeatRef struct {
	OrganizationID uuid.UUID
	ServiceID      uuid.UUID
	EnvironmentID  uuid.UUID
	InstanceID     string
}

type StalledRolloutCandidate struct {
	ServiceRollout
	ServiceSlug     string
	ServiceName     string
	OwnerTeamID     uuid.UUID
	OwnerTeamName   string
	EnvironmentSlug string
	IsProduction    bool
	RequestedBy     uuid.UUID
}

type RuntimeReader interface {
	ResolveTarget(ctx context.Context, orgID uuid.UUID, projectRef, serviceRef, envRef string) (*runtime.ResolvedTarget, error)
	GetVersionVector(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) (runtime.VersionVector, error)
}

type OutboxEnqueuer interface {
	Enqueue(ctx context.Context, orgID uuid.UUID, projectID, envID *uuid.UUID, eventType string, payload map[string]any) error
}

type TelemetryRepository interface {
	UpsertHeartbeat(ctx context.Context, hb *InstanceHeartbeat) error
	MarkInstanceDeregistered(ctx context.Context, orgID, serviceID, envID uuid.UUID, instanceID string, now time.Time) error
	ListActiveHeartbeats(ctx context.Context, orgID, serviceID, envID uuid.UUID) ([]InstanceHeartbeat, error)
	UpdateHeartbeatDrift(ctx context.Context, id uuid.UUID, status DriftStatus, reasons []DriftReason) error
	SupersedeInProgressRollouts(ctx context.Context, orgID, serviceID, envID uuid.UUID, now time.Time) error
	CreateServiceRollout(ctx context.Context, rollout *ServiceRollout) error
	GetInProgressRollout(ctx context.Context, orgID, serviceID, envID uuid.UUID) (*ServiceRollout, error)
	UpdateServiceRollout(ctx context.Context, rollout *ServiceRollout) error
	GetServiceNameByID(ctx context.Context, orgID, serviceID uuid.UUID) (string, error)
	GetChangeScopeMeta(ctx context.Context, orgID, projectID, changeID uuid.UUID) (*ChangeScopeMeta, error)
	ListRolloutsByChangeRequest(ctx context.Context, orgID, projectID, changeID uuid.UUID) ([]ServiceRolloutView, error)
	MarkStaleHeartbeats(ctx context.Context, cutoff time.Time) ([]StaleHeartbeatRef, error)
	ListStalledRolloutCandidates(ctx context.Context, cutoff time.Time) ([]StalledRolloutCandidate, error)
	MarkRolloutStalled(ctx context.Context, rolloutID uuid.UUID, now time.Time) (bool, error)
	PruneHistoricalHeartbeats(ctx context.Context, cutoff time.Time) (int, error)
}
