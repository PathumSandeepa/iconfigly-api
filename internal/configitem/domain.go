package configitem

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

const (
	configKeyMinLength = 2
	configKeyMaxLength = 128
)

var (
	configKeyPattern          = regexp.MustCompile(`^[A-Z0-9_.-]+$`)
	sensitiveConfigSubstrings = []string{"PASSWORD", "SECRET", "PRIVATE_KEY", "TOKEN"}
)

// ConfigKey is a validated, normalized configuration key name.
type ConfigKey string

// NewConfigKey normalizes a raw key to uppercase and enforces format and secret-separation invariants.
func NewConfigKey(raw string) (ConfigKey, error) {
	value := strings.ToUpper(strings.TrimSpace(raw))

	if len(value) < configKeyMinLength || len(value) > configKeyMaxLength {
		return "", apperror.Validation("invalid config key", map[string]string{
			"config_key": "must be between 2 and 128 characters",
		})
	}

	if !configKeyPattern.MatchString(value) {
		return "", apperror.Validation("invalid config key", map[string]string{
			"config_key": "must contain only letters, digits, underscores, dots, and hyphens",
		})
	}

	for _, marker := range sensitiveConfigSubstrings {
		if strings.Contains(value, marker) {
			return "", apperror.Validation(
				"secret-like keys cannot be stored in plain config items; use a SecretRef (openbao://...) instead",
				map[string]string{
					"config_key": "contains sensitive marker " + marker + "; register a SecretRef instead",
				},
			)
		}
	}

	return ConfigKey(value), nil
}

func (k ConfigKey) String() string {
	return string(k)
}

type ValueType string

const (
	ValueTypeString  ValueType = "STRING"
	ValueTypeNumber  ValueType = "NUMBER"
	ValueTypeBoolean ValueType = "BOOLEAN"
	ValueTypeJSON    ValueType = "JSON"
)

// IsValidValueType reports whether vt is one of the supported configuration value types.
func IsValidValueType(vt ValueType) bool {
	switch vt {
	case ValueTypeString, ValueTypeNumber, ValueTypeBoolean, ValueTypeJSON:
		return true
	default:
		return false
	}
}

// ValidateValue verifies that raw conforms to the declared ValueType.
func ValidateValue(vt ValueType, raw string) error {
	if !IsValidValueType(vt) {
		return apperror.Validation("invalid config value type", map[string]string{
			"value_type": "must be one of STRING, NUMBER, BOOLEAN, JSON",
		})
	}

	switch vt {
	case ValueTypeString:
		return nil
	case ValueTypeNumber:
		num, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(num) || math.IsInf(num, 0) {
			return apperror.Validation("invalid config value for NUMBER type", map[string]string{
				"config_value": "must be a finite numeric value",
			})
		}
		return nil
	case ValueTypeBoolean:
		if raw != "true" && raw != "false" {
			return apperror.Validation("invalid config value for BOOLEAN type", map[string]string{
				"config_value": "must be 'true' or 'false'",
			})
		}
		return nil
	case ValueTypeJSON:
		if !json.Valid([]byte(raw)) {
			return apperror.Validation("invalid config value for JSON type", map[string]string{
				"config_value": "must be valid JSON",
			})
		}
		return nil
	default:
		return nil
	}
}

// ConfigItem represents a logical configuration key belonging to a (service, environment) pair.
type ConfigItem struct {
	ID                   uuid.UUID `json:"id"`
	OrganizationID       uuid.UUID `json:"organization_id"`
	ProjectID            uuid.UUID `json:"project_id"`
	EnvironmentID        uuid.UUID `json:"environment_id"`
	ServiceID            uuid.UUID `json:"service_id"`
	Key                  ConfigKey `json:"config_key"`
	ValueType            ValueType `json:"value_type"`
	Description          string    `json:"description"`
	CurrentVersionNumber int       `json:"current_version_number"`
	CurrentValue         string    `json:"current_value"`
	IsDeleted            bool      `json:"is_deleted"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// NewConfigItem constructs and validates a new ConfigItem aggregate root at version 1.
func NewConfigItem(
	orgID, projectID, envID, serviceID uuid.UUID,
	key ConfigKey,
	valueType ValueType,
	value string,
	description string,
) (*ConfigItem, error) {
	if valueType == "" {
		valueType = ValueTypeString
	}
	if err := ValidateValue(valueType, value); err != nil {
		return nil, err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return &ConfigItem{
		ID:                   uuid.Must(uuid.NewV7()),
		OrganizationID:       orgID,
		ProjectID:            projectID,
		EnvironmentID:        envID,
		ServiceID:            serviceID,
		Key:                  key,
		ValueType:            valueType,
		Description:          strings.TrimSpace(description),
		CurrentVersionNumber: 1,
		CurrentValue:         value,
		IsDeleted:            false,
		CreatedAt:            now,
		UpdatedAt:            now,
	}, nil
}

// ApplyMutation updates the item's value, type, and version number for a forward version append.
func (c *ConfigItem) ApplyMutation(valueType ValueType, value, description string) error {
	if valueType == "" {
		valueType = c.ValueType
	}
	if err := ValidateValue(valueType, value); err != nil {
		return err
	}

	c.ValueType = valueType
	c.CurrentValue = value
	if trimmed := strings.TrimSpace(description); trimmed != "" {
		c.Description = trimmed
	}
	c.CurrentVersionNumber++
	c.IsDeleted = false
	c.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
	return nil
}

// MarkDeleted increments the version pointer and soft-deletes the item while preserving history.
func (c *ConfigItem) MarkDeleted() {
	c.CurrentVersionNumber++
	c.IsDeleted = true
	c.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
}

// ConfigVersion is an immutable snapshot of a ConfigItem's value at a specific version number.
type ConfigVersion struct {
	ID                  uuid.UUID  `json:"id"`
	OrganizationID      uuid.UUID  `json:"organization_id"`
	ConfigItemID        uuid.UUID  `json:"config_item_id"`
	VersionNumber       int        `json:"version_number"`
	ConfigValue         string     `json:"config_value"`
	ChangeRequestID     *uuid.UUID `json:"change_request_id,omitempty"`
	RollbackFromVersion *int       `json:"rollback_from_version,omitempty"`
	CreatedBy           *uuid.UUID `json:"created_by,omitempty"`
	Reason              string     `json:"reason"`
	CreatedAt           time.Time  `json:"created_at"`
}

// KeyMutation describes a single key change inside a batch mutation.
type KeyMutation struct {
	Key         string    `json:"config_key"`
	ValueType   ValueType `json:"value_type"`
	Value       string    `json:"config_value"`
	Description string    `json:"description,omitempty"`
	Delete      bool      `json:"delete,omitempty"`
}

type DiffType string

const (
	DiffAdded     DiffType = "ADDED"
	DiffModified  DiffType = "MODIFIED"
	DiffRemoved   DiffType = "REMOVED"
	DiffUnchanged DiffType = "UNCHANGED"
)

type ConfigVersionDiff struct {
	OldVersion int      `json:"old_version"`
	NewVersion int      `json:"new_version"`
	OldValue   string   `json:"old_value"`
	NewValue   string   `json:"new_value"`
	DiffType   DiffType `json:"diff_type"`
}

type ConfigEntry struct {
	Key       string    `json:"config_key"`
	ValueType ValueType `json:"value_type"`
	Value     string    `json:"config_value"`
}

type ConfigDiffEntry struct {
	Key      string       `json:"config_key"`
	DiffType DiffType     `json:"diff_type"`
	Before   *ConfigEntry `json:"before,omitempty"`
	After    *ConfigEntry `json:"after,omitempty"`
}

type EnvComparisonValueDiff struct {
	Key             string    `json:"config_key"`
	SourceValueType ValueType `json:"source_value_type"`
	TargetValueType ValueType `json:"target_value_type"`
	SourceValue     string    `json:"source_value"`
	TargetValue     string    `json:"target_value"`
}

type EnvironmentComparisonResult struct {
	SourceEnvSlug   string                   `json:"source_env_slug"`
	TargetEnvSlug   string                   `json:"target_env_slug"`
	MissingInTarget []ConfigEntry            `json:"missing_in_target"`
	MissingInSource []ConfigEntry            `json:"missing_in_source"`
	ValueDiffs      []EnvComparisonValueDiff `json:"value_diffs"`
	MatchingKeys    []string                 `json:"matching_keys"`
}
