package secretprovider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
	"github.com/google/uuid"
)

const (
	defaultMockLeaseTTLSeconds = 3600
	openbaoScheme              = "openbao"
)

// MockProvider is a deterministic, thread-safe in-memory SecretProvider adapter
// used during development and fast unit testing.
type MockProvider struct {
	mu       sync.RWMutex
	versions map[string]int
	leases   map[string]*DynamicLease
}

// NewMockProvider constructs a MockProvider.
func NewMockProvider() *MockProvider {
	return &MockProvider{
		versions: make(map[string]int),
		leases:   make(map[string]*DynamicLease),
	}
}

// Name returns the canonical provider type identifier ("MOCK").
func (p *MockProvider) Name() string {
	return ProviderTypeMock
}

// Ping reports the in-memory mock provider as always healthy.
func (p *MockProvider) Ping(_ context.Context) error {
	return nil
}

// ValidateRef enforces the canonical openbao://<mount>/<path>#<field> or
// openbao://database/creds/<role_name> URI format.
func (p *MockProvider) ValidateRef(_ context.Context, secretURI string) error {
	_, err := parseOpenBaoURI(secretURI)
	return err
}

// ResolveSecret returns a deterministic masked test credential for secretURI without logging or persistence.
func (p *MockProvider) ResolveSecret(ctx context.Context, secretURI string, versionHint int) (*ResolvedSecret, error) {
	parsed, err := parseOpenBaoURI(secretURI)
	if err != nil {
		return nil, err
	}
	_ = ctx

	p.mu.RLock()
	tracked := p.versions[secretURI]
	p.mu.RUnlock()

	effectiveVersion := max(tracked, max(versionHint, 1))
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s|v%d", secretURI, effectiveVersion)))
	maskedValue := fmt.Sprintf("mock_val_%s_v%d", hex.EncodeToString(digest[:6]), effectiveVersion)

	return &ResolvedSecret{
		Value:           redact.NewSecretString(maskedValue),
		Version:         effectiveVersion,
		LeaseTTLSeconds: defaultMockLeaseTTLSeconds,
		EngineType:      parsed.engineType,
	}, nil
}

// RotateSecret atomically increments the tracked version counter for secretURI and returns the new version.
func (p *MockProvider) RotateSecret(_ context.Context, secretURI string, metadata map[string]string) (int, error) {
	if _, err := parseOpenBaoURI(secretURI); err != nil {
		return 0, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	current := p.versions[secretURI]
	if current < 1 {
		current = 1
	}
	if rawHint, ok := metadata["current_version"]; ok {
		if parsed, err := strconv.Atoi(rawHint); err == nil && parsed > current {
			current = parsed
		}
	}

	next := current + 1
	p.versions[secretURI] = next
	return next, nil
}

// IssueDynamicLease issues a simulated ephemeral username/password lease for ttl duration.
func (p *MockProvider) IssueDynamicLease(_ context.Context, secretURI string, ttl time.Duration) (*DynamicLease, error) {
	if _, err := parseOpenBaoURI(secretURI); err != nil {
		return nil, err
	}
	if ttl <= 0 {
		return nil, apperror.Validation("invalid lease ttl", map[string]string{
			"ttl": "must be greater than zero",
		})
	}

	leaseID := "mock-lease-" + uuid.Must(uuid.NewV7()).String()
	digest := sha256.Sum256([]byte(secretURI + "|" + leaseID))
	hexDigest := hex.EncodeToString(digest[:])

	lease := &DynamicLease{
		LeaseID:    leaseID,
		Username:   "v_mock_" + hexDigest[:12],
		Password:   redact.NewSecretString("mock_pass_" + hexDigest[12:36]),
		TTLSeconds: int(ttl.Seconds()),
		ExpiresAt:  time.Now().UTC().Add(ttl).Truncate(time.Microsecond),
	}

	p.mu.Lock()
	p.leases[leaseID] = lease
	p.mu.Unlock()

	leaseCopy := *lease
	return &leaseCopy, nil
}

// RevokeLease removes an active dynamic lease from the mock registry.
func (p *MockProvider) RevokeLease(_ context.Context, leaseID string) error {
	trimmed := strings.TrimSpace(leaseID)
	if trimmed == "" {
		return apperror.Validation("invalid lease id", map[string]string{
			"lease_id": "is required",
		})
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.leases[trimmed]; !exists {
		return apperror.NotFound("dynamic lease")
	}
	delete(p.leases, trimmed)
	return nil
}

func invalidSecretURI(reason string) error {
	return apperror.Validation("invalid secret URI", map[string]string{
		"secret_uri": reason,
	})
}
