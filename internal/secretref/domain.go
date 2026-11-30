package secretref

import (
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

const (
	refKeyMinLength          = 2
	refKeyMaxLength          = 128
	openbaoScheme            = "openbao"
	defaultMaxLeaseTTLSecond = 86400
	minMaxLeaseTTLSecond     = 300
	maxMaxLeaseTTLSecond     = 86400
)

var refKeyPattern = regexp.MustCompile(`^[A-Z0-9_.-]+$`)

type ProviderType string

const (
	ProviderMock    ProviderType = "MOCK"
	ProviderOpenBao ProviderType = "OPENBAO"
)

// IsValidProviderType reports whether pt is a supported secret provider backend.
func IsValidProviderType(pt ProviderType) bool {
	switch pt {
	case ProviderMock, ProviderOpenBao:
		return true
	default:
		return false
	}
}

// EngineType identifies which OpenBao secrets engine backs a SecretRef.
type EngineType string

const (
	EngineKVV2            EngineType = "KV_V2"
	EngineDatabaseDynamic EngineType = "DATABASE_DYNAMIC"
)

// IsValidEngineType reports whether et is a supported secret engine type.
func IsValidEngineType(et EngineType) bool {
	switch et {
	case EngineKVV2, EngineDatabaseDynamic:
		return true
	default:
		return false
	}
}

// SecretURI is a validated external secret pointer (e.g. openbao://secret/uat/payments-db#password
// or openbao://database/creds/payments-db-readonly).
type SecretURI string

// NewSecretURI validates that raw uses openbao://, has no query string or credentials,
// and specifies either a KV v2 mount/path#field or database/creds/<role_name>.
func NewSecretURI(raw string) (SecretURI, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", invalidSecretURI("is required")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", invalidSecretURI("must be a valid URI")
	}
	if parsed.Scheme != openbaoScheme {
		return "", invalidSecretURI("must start with openbao://")
	}
	if parsed.User != nil {
		return "", invalidSecretURI("must not embed raw credentials in URI")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return "", invalidSecretURI("must not contain query strings")
	}
	if parsed.Host == "" {
		return "", invalidSecretURI("must include a secret mount host")
	}

	trimmedPath := strings.Trim(parsed.Path, "/")
	if trimmedPath == "" {
		return "", invalidSecretURI("must include environment and target path segments")
	}
	parts := strings.Split(trimmedPath, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", invalidSecretURI("contains invalid path segment")
		}
	}

	if parsed.Host == "database" && parts[0] == "creds" {
		if len(parts) != 2 || strings.TrimSpace(parsed.Fragment) != "" {
			return "", invalidSecretURI("database dynamic URIs must follow openbao://database/creds/<role_name> without #<field>")
		}
		return SecretURI(trimmed), nil
	}

	if len(parts) < 2 {
		return "", invalidSecretURI("must include environment and target path segments")
	}
	if strings.TrimSpace(parsed.Fragment) == "" {
		return "", invalidSecretURI("must specify a #<field> fragment")
	}

	return SecretURI(trimmed), nil
}

func (u SecretURI) String() string {
	return string(u)
}

// InferEngineFromURI returns the implied EngineType and dynamic role name (when DATABASE_DYNAMIC).
func InferEngineFromURI(uri SecretURI) (EngineType, string) {
	parsed, err := url.Parse(strings.TrimSpace(string(uri)))
	if err != nil {
		return EngineKVV2, ""
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if parsed.Host == "database" && len(parts) == 2 && parts[0] == "creds" {
		return EngineDatabaseDynamic, parts[1]
	}
	return EngineKVV2, ""
}

func invalidSecretURI(reason string) error {
	return apperror.Validation("invalid secret URI", map[string]string{
		"secret_uri": reason,
	})
}

func normalizeRefKey(raw string) (string, error) {
	key := strings.ToUpper(strings.TrimSpace(raw))
	if len(key) < refKeyMinLength || len(key) > refKeyMaxLength {
		return "", apperror.Validation("invalid secret reference key", map[string]string{
			"ref_key": "must be between 2 and 128 characters",
		})
	}
	if !refKeyPattern.MatchString(key) {
		return "", apperror.Validation("invalid secret reference key", map[string]string{
			"ref_key": "must contain only letters, digits, underscores, dots, and hyphens",
		})
	}
	return key, nil
}

// SecretRef stores a URI pointer to an external secret associated with a Resource and/or Service.
// Raw secret values are never persisted in PostgreSQL.
type SecretRef struct {
	ID                   uuid.UUID    `json:"id"`
	OrganizationID       uuid.UUID    `json:"organization_id"`
	ProjectID            uuid.UUID    `json:"project_id"`
	EnvironmentID        uuid.UUID    `json:"environment_id"`
	ResourceID           *uuid.UUID   `json:"resource_id,omitempty"`
	ServiceID            *uuid.UUID   `json:"service_id,omitempty"`
	RefKey               string       `json:"ref_key"`
	ProviderType         ProviderType `json:"provider_type"`
	EngineType           EngineType   `json:"engine_type"`
	DynamicRoleName      string       `json:"dynamic_role_name,omitempty"`
	MaxLeaseTTLSeconds   int          `json:"max_lease_ttl_seconds"`
	SecretURI            SecretURI    `json:"secret_uri"`
	VersionHint          int          `json:"version_hint"`
	RotationIntervalDays *int         `json:"rotation_interval_days,omitempty"`
	LastRotatedAt        time.Time    `json:"last_rotated_at"`
	CreatedBy            *uuid.UUID   `json:"created_by,omitempty"`
	CreatedAt            time.Time    `json:"created_at"`
	UpdatedAt            time.Time    `json:"updated_at"`
}

// NewSecretRef constructs and validates a new KV_V2/inferred SecretRef aggregate.
func NewSecretRef(
	orgID, projectID, envID uuid.UUID,
	resourceID, serviceID *uuid.UUID,
	rawRefKey string,
	providerType ProviderType,
	secretURI SecretURI,
	rotationIntervalDays *int,
	createdBy *uuid.UUID,
) (*SecretRef, error) {
	return NewSecretRefWithEngine(
		orgID, projectID, envID,
		resourceID, serviceID,
		rawRefKey, providerType, "", "", 0,
		secretURI, rotationIntervalDays, createdBy,
	)
}

// NewSecretRefWithEngine constructs and validates a SecretRef with explicit engine and lease TTL policy.
func NewSecretRefWithEngine(
	orgID, projectID, envID uuid.UUID,
	resourceID, serviceID *uuid.UUID,
	rawRefKey string,
	providerType ProviderType,
	engineType EngineType,
	dynamicRoleName string,
	maxLeaseTTLSeconds int,
	secretURI SecretURI,
	rotationIntervalDays *int,
	createdBy *uuid.UUID,
) (*SecretRef, error) {
	if (resourceID == nil || *resourceID == uuid.Nil) && (serviceID == nil || *serviceID == uuid.Nil) {
		return nil, apperror.Validation("secret reference target is required", map[string]string{
			"target": "must specify resource_id, service_id, or both",
		})
	}

	refKey, err := normalizeRefKey(rawRefKey)
	if err != nil {
		return nil, err
	}

	if providerType == "" {
		providerType = ProviderMock
	}
	if !IsValidProviderType(providerType) {
		return nil, apperror.Validation("invalid provider type", map[string]string{
			"provider_type": "must be MOCK or OPENBAO",
		})
	}

	inferredEngine, inferredRole := InferEngineFromURI(secretURI)
	if engineType == "" {
		engineType = inferredEngine
	}
	if !IsValidEngineType(engineType) {
		return nil, apperror.Validation("invalid engine type", map[string]string{
			"engine_type": "must be KV_V2 or DATABASE_DYNAMIC",
		})
	}
	if engineType != inferredEngine {
		return nil, apperror.Validation("engine_type does not match secret_uri format", map[string]string{
			"engine_type": "does not match the secret_uri engine scheme",
		})
	}

	roleName := strings.TrimSpace(dynamicRoleName)
	if engineType == EngineDatabaseDynamic {
		if roleName == "" {
			roleName = inferredRole
		}
		if roleName == "" {
			return nil, apperror.Validation("dynamic_role_name is required for DATABASE_DYNAMIC", map[string]string{
				"dynamic_role_name": "is required",
			})
		}
	} else {
		roleName = ""
	}

	if maxLeaseTTLSeconds == 0 {
		maxLeaseTTLSeconds = defaultMaxLeaseTTLSecond
	}
	if maxLeaseTTLSeconds < minMaxLeaseTTLSecond || maxLeaseTTLSeconds > maxMaxLeaseTTLSecond {
		return nil, apperror.Validation("invalid max_lease_ttl_seconds", map[string]string{
			"max_lease_ttl_seconds": "must be between 300 and 86400 seconds",
		})
	}

	if rotationIntervalDays != nil && *rotationIntervalDays <= 0 {
		return nil, apperror.Validation("invalid rotation interval", map[string]string{
			"rotation_interval_days": "must be a positive integer",
		})
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return &SecretRef{
		ID:                   uuid.Must(uuid.NewV7()),
		OrganizationID:       orgID,
		ProjectID:            projectID,
		EnvironmentID:        envID,
		ResourceID:           resourceID,
		ServiceID:            serviceID,
		RefKey:               refKey,
		ProviderType:         providerType,
		EngineType:           engineType,
		DynamicRoleName:      roleName,
		MaxLeaseTTLSeconds:   maxLeaseTTLSeconds,
		SecretURI:            secretURI,
		VersionHint:          1,
		RotationIntervalDays: rotationIntervalDays,
		LastRotatedAt:        now,
		CreatedBy:            createdBy,
		CreatedAt:            now,
		UpdatedAt:            now,
	}, nil
}

type CreateSecretRefCmd struct {
	EnvironmentID        uuid.UUID    `json:"environment_id"`
	ResourceID           *uuid.UUID   `json:"resource_id,omitempty"`
	ServiceID            *uuid.UUID   `json:"service_id,omitempty"`
	RefKey               string       `json:"ref_key"`
	ProviderType         ProviderType `json:"provider_type"`
	EngineType           EngineType   `json:"engine_type,omitempty"`
	DynamicRoleName      string       `json:"dynamic_role_name,omitempty"`
	MaxLeaseTTLSeconds   int          `json:"max_lease_ttl_seconds,omitempty"`
	SecretURI            string       `json:"secret_uri"`
	RotationIntervalDays *int         `json:"rotation_interval_days,omitempty"`
}

type ListFilter struct {
	EnvironmentID *uuid.UUID
	ResourceID    *uuid.UUID
	ServiceID     *uuid.UUID
}

type ResolvedSecretDTO struct {
	SecretRefID     uuid.UUID    `json:"secret_ref_id"`
	RefKey          string       `json:"ref_key"`
	ProviderType    ProviderType `json:"provider_type"`
	SecretURI       string       `json:"secret_uri"`
	Value           string       `json:"value"`
	Version         int          `json:"version"`
	LeaseTTLSeconds int          `json:"lease_ttl_seconds"`
}

// VerifySecretRefResult summarizes live connectivity and version metadata in the secret engine
// without ever returning secret material.
type VerifySecretRefResult struct {
	SecretRefID    uuid.UUID    `json:"secret_ref_id"`
	ProviderType   ProviderType `json:"provider_type"`
	EngineType     EngineType   `json:"engine_type"`
	Exists         bool         `json:"exists"`
	CurrentVersion int          `json:"current_version"`
}

// LeaseStatus represents the lifecycle state of a dynamic OpenBao database lease.
type LeaseStatus string

const (
	LeaseStatusActive           LeaseStatus = "ACTIVE"
	LeaseStatusExpired          LeaseStatus = "EXPIRED"
	LeaseStatusRevoked          LeaseStatus = "REVOKED"
	LeaseStatusRevocationFailed LeaseStatus = "REVOCATION_FAILED"
)

// IsValidLeaseStatus reports whether s is a valid secret_leases status value.
func IsValidLeaseStatus(s LeaseStatus) bool {
	switch s {
	case LeaseStatusActive, LeaseStatusExpired, LeaseStatusRevoked, LeaseStatusRevocationFailed:
		return true
	default:
		return false
	}
}

// SecretLease tracks the lifecycle of an ephemeral credential lease in secret_leases.
// Generated dynamic passwords are never stored in this struct or in PostgreSQL.
type SecretLease struct {
	ID                 uuid.UUID    `json:"id"`
	OrganizationID     uuid.UUID    `json:"organization_id"`
	ProjectID          uuid.UUID    `json:"project_id"`
	EnvironmentID      uuid.UUID    `json:"environment_id"`
	AccessRequestID    *uuid.UUID   `json:"access_request_id,omitempty"`
	SecretRefID        uuid.UUID    `json:"secret_ref_id"`
	UserID             uuid.UUID    `json:"user_id"`
	ProviderType       ProviderType `json:"provider_type"`
	OpenBaoLeaseID     string       `json:"openbao_lease_id"`
	EphemeralUsername  string       `json:"ephemeral_username"`
	LeaseTTLSeconds    int          `json:"lease_ttl_seconds"`
	Status             LeaseStatus  `json:"status"`
	RevocationAttempts int          `json:"revocation_attempts"`
	LastError          string       `json:"last_error,omitempty"`
	IssuedAt           time.Time    `json:"issued_at"`
	ExpiresAt          time.Time    `json:"expires_at"`
	RevokedAt          *time.Time   `json:"revoked_at,omitempty"`
}

// LeaseListFilter narrows SecretLease queries for a project.
type LeaseListFilter struct {
	EnvironmentID   *uuid.UUID
	Status          *LeaseStatus
	AccessRequestID *uuid.UUID
}
