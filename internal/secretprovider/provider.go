package secretprovider

import (
	"context"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
)

const (
	// ProviderTypeMock identifies the deterministic in-memory mock adapter.
	ProviderTypeMock = "MOCK"
	// ProviderTypeOpenBao identifies the live OpenBao HTTP adapter.
	ProviderTypeOpenBao = "OPENBAO"

	// EngineTypeKVV2 identifies KV version 2 static/rotatable secret paths.
	EngineTypeKVV2 = "KV_V2"
	// EngineTypeDatabaseDynamic identifies OpenBao Database Dynamic Secrets roles.
	EngineTypeDatabaseDynamic = "DATABASE_DYNAMIC"
)

// ResolvedSecret holds an ephemeral resolved credential value from a SecretProvider.
// Value is wrapped in redact.SecretString so it is never logged or persisted in PostgreSQL.
type ResolvedSecret struct {
	Value           redact.SecretString `json:"value"`
	Version         int                 `json:"version"`
	LeaseTTLSeconds int                 `json:"lease_ttl_seconds"`
	EngineType      string              `json:"engine_type"`
}

// DynamicLease represents a time-boxed credential lease issued by a SecretProvider.
type DynamicLease struct {
	LeaseID    string              `json:"lease_id"`
	Username   string              `json:"username"`
	Password   redact.SecretString `json:"password"`
	TTLSeconds int                 `json:"ttl_seconds"`
	ExpiresAt  time.Time           `json:"expires_at"`
}

// SecretProvider defines the hexagonal port for external secret engines (e.g. Mock, OpenBao).
type SecretProvider interface {
	Name() string
	Ping(ctx context.Context) error
	ValidateRef(ctx context.Context, secretURI string) error
	ResolveSecret(ctx context.Context, secretURI string, versionHint int) (*ResolvedSecret, error)
	RotateSecret(ctx context.Context, secretURI string, metadata map[string]string) (newVersion int, err error)
	IssueDynamicLease(ctx context.Context, secretURI string, ttl time.Duration) (*DynamicLease, error)
	RevokeLease(ctx context.Context, leaseID string) error
}
