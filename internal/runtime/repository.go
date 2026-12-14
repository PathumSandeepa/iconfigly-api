package runtime

import (
	"context"

	"github.com/google/uuid"
)

type ResolvedTarget struct {
	OrganizationID  uuid.UUID
	ProjectID       uuid.UUID
	ProjectSlug     string
	ServiceID       uuid.UUID
	ServiceSlug     string
	EnvironmentID   uuid.UUID
	EnvironmentSlug string
}

type AttachedSecretRef struct {
	ID           uuid.UUID
	ResourceID   *uuid.UUID
	ServiceID    *uuid.UUID
	RefKey       string
	ProviderType string
	EngineType   string
	SecretURI    string
	VersionHint  int
}

type RuntimeRepository interface {
	ResolveTarget(ctx context.Context, orgID uuid.UUID, projectRef, serviceRef, envRef string) (*ResolvedTarget, error)
	GetVersionVector(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) (VersionVector, error)
	ListActiveConfigs(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) (map[string]string, error)
	ListBoundResources(ctx context.Context, orgID, serviceID, envID uuid.UUID) ([]ResourceBindingEnv, error)
	ListAttachedSecretRefs(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID) ([]AttachedSecretRef, error)
}
