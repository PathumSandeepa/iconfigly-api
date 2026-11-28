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
	refKeyMinLength = 2
	refKeyMaxLength = 128
	openbaoScheme   = "openbao"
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

// SecretURI is a validated external secret pointer (e.g. openbao://secret/uat/payments-db#password).
type SecretURI string

// NewSecretURI validates that raw uses openbao://, has no query string or credentials,
// and specifies a mount, path, and #key fragment.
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

	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) < 2 {
		return "", invalidSecretURI("must include environment and target path segments")
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", invalidSecretURI("contains invalid path segment")
		}
	}

	if strings.TrimSpace(parsed.Fragment) == "" {
		return "", invalidSecretURI("must specify a #<field> fragment")
	}

	return SecretURI(trimmed), nil
}

func (u SecretURI) String() string {
	return string(u)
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
	SecretURI            SecretURI    `json:"secret_uri"`
	VersionHint          int          `json:"version_hint"`
	RotationIntervalDays *int         `json:"rotation_interval_days,omitempty"`
	LastRotatedAt        time.Time    `json:"last_rotated_at"`
	CreatedBy            *uuid.UUID   `json:"created_by,omitempty"`
	CreatedAt            time.Time    `json:"created_at"`
	UpdatedAt            time.Time    `json:"updated_at"`
}

// NewSecretRef constructs and validates a new SecretRef aggregate.
func NewSecretRef(
	orgID, projectID, envID uuid.UUID,
	resourceID, serviceID *uuid.UUID,
	rawRefKey string,
	providerType ProviderType,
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
