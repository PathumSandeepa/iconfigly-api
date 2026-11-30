package secretprovider

import (
	"context"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
)

// Registry routes SecretProvider calls across registered adapters (e.g. OPENBAO, MOCK)
// while implementing SecretProvider itself for default single-provider callers.
type Registry struct {
	defaultType string
	providers   map[string]SecretProvider
}

// NewRegistry constructs a multi-provider Registry indexed by uppercased provider Name().
func NewRegistry(defaultType string, providers ...SecretProvider) *Registry {
	reg := &Registry{
		defaultType: strings.ToUpper(strings.TrimSpace(defaultType)),
		providers:   make(map[string]SecretProvider, len(providers)),
	}
	for _, prov := range providers {
		if prov == nil {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(prov.Name()))
		if key == "" {
			continue
		}
		reg.providers[key] = prov
		if reg.defaultType == "" {
			reg.defaultType = key
		}
	}
	return reg
}

// ForType returns the registered SecretProvider matching providerType (or the default when empty).
func (r *Registry) ForType(providerType string) (SecretProvider, error) {
	key := strings.ToUpper(strings.TrimSpace(providerType))
	if key == "" {
		key = r.defaultType
	}
	if prov, ok := r.providers[key]; ok {
		return prov, nil
	}
	return nil, apperror.Validation("unsupported secret provider type", map[string]string{
		"provider_type": "must be one of the registered secret providers",
	})
}

// Name returns the default provider name configured on the Registry.
func (r *Registry) Name() string {
	if prov, err := r.ForType(r.defaultType); err == nil {
		return prov.Name()
	}
	return r.defaultType
}

// Ping delegates health checking to the default provider.
func (r *Registry) Ping(ctx context.Context) error {
	prov, err := r.ForType(r.defaultType)
	if err != nil {
		return err
	}
	return prov.Ping(ctx)
}

// ValidateRef delegates URI validation to the default provider.
func (r *Registry) ValidateRef(ctx context.Context, secretURI string) error {
	prov, err := r.ForType(r.defaultType)
	if err != nil {
		return err
	}
	return prov.ValidateRef(ctx, secretURI)
}

// ResolveSecret delegates secret resolution to the default provider.
func (r *Registry) ResolveSecret(ctx context.Context, secretURI string, versionHint int) (*ResolvedSecret, error) {
	prov, err := r.ForType(r.defaultType)
	if err != nil {
		return nil, err
	}
	return prov.ResolveSecret(ctx, secretURI, versionHint)
}

// RotateSecret delegates secret rotation to the default provider.
func (r *Registry) RotateSecret(ctx context.Context, secretURI string, metadata map[string]string) (int, error) {
	prov, err := r.ForType(r.defaultType)
	if err != nil {
		return 0, err
	}
	return prov.RotateSecret(ctx, secretURI, metadata)
}

// IssueDynamicLease delegates dynamic credential issuance to the default provider.
func (r *Registry) IssueDynamicLease(ctx context.Context, secretURI string, ttl time.Duration) (*DynamicLease, error) {
	prov, err := r.ForType(r.defaultType)
	if err != nil {
		return nil, err
	}
	return prov.IssueDynamicLease(ctx, secretURI, ttl)
}

// RevokeLease delegates lease revocation to the default provider.
func (r *Registry) RevokeLease(ctx context.Context, leaseID string) error {
	prov, err := r.ForType(r.defaultType)
	if err != nil {
		return err
	}
	return prov.RevokeLease(ctx, leaseID)
}
