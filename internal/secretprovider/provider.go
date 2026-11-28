package secretprovider

import (
	"context"
	"time"
)

// ResolvedSecret holds an ephemeral resolved credential value from a SecretProvider.
// It must never be logged or persisted in PostgreSQL.
type ResolvedSecret struct {
	Value           string `json:"value"`
	Version         int    `json:"version"`
	LeaseTTLSeconds int    `json:"lease_ttl_seconds"`
}

// DynamicLease represents a time-boxed credential lease issued by a SecretProvider.
type DynamicLease struct {
	LeaseID   string    `json:"lease_id"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SecretProvider defines the hexagonal port for external secret engines (e.g. Mock, OpenBao).
type SecretProvider interface {
	Name() string
	ValidateRef(ctx context.Context, secretURI string) error
	ResolveSecret(ctx context.Context, secretURI string, versionHint int) (*ResolvedSecret, error)
	RotateSecret(ctx context.Context, secretURI string, metadata map[string]string) (newVersion int, err error)
	IssueDynamicLease(ctx context.Context, secretURI string, ttl time.Duration) (*DynamicLease, error)
	RevokeLease(ctx context.Context, leaseID string) error
}
