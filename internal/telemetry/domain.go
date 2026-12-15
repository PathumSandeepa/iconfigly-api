package telemetry

import (
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type ClientType string

const (
	ClientCLI         ClientType = "CLI"
	ClientSDKJS       ClientType = "SDK_JS"
	ClientSDKGo       ClientType = "SDK_GO"
	ClientSDKJava     ClientType = "SDK_JAVA"
	ClientK8SOperator ClientType = "K8S_OPERATOR"
)

func IsValidClientType(ct ClientType) bool {
	switch ct {
	case ClientCLI, ClientSDKJS, ClientSDKGo, ClientSDKJava, ClientK8SOperator:
		return true
	default:
		return false
	}
}

type DriftStatus string

const (
	DriftInSync       DriftStatus = "IN_SYNC"
	DriftDrifted      DriftStatus = "DRIFTED"
	DriftStale        DriftStatus = "STALE"
	DriftDeregistered DriftStatus = "DEREGISTERED"
)

func IsValidDriftStatus(ds DriftStatus) bool {
	switch ds {
	case DriftInSync, DriftDrifted, DriftStale, DriftDeregistered:
		return true
	default:
		return false
	}
}

type RolloutStatus string

const (
	RolloutInProgress RolloutStatus = "IN_PROGRESS"
	RolloutCompleted  RolloutStatus = "COMPLETED"
	RolloutStalled    RolloutStatus = "STALLED"
	RolloutSuperseded RolloutStatus = "SUPERSEDED"
)

func IsValidRolloutStatus(rs RolloutStatus) bool {
	switch rs {
	case RolloutInProgress, RolloutCompleted, RolloutStalled, RolloutSuperseded:
		return true
	default:
		return false
	}
}

const (
	DimensionServiceConfig    = "SERVICE_CONFIG"
	DimensionResourceMetadata = "RESOURCE_METADATA"
	DimensionSecretRef        = "SECRET_REF"
)

type DriftReason struct {
	Dimension string `json:"dimension"`
	Key       string `json:"key"`
	Expected  int    `json:"expected"`
	Actual    int    `json:"actual"`
}

type InstanceHeartbeat struct {
	ID                     uuid.UUID      `json:"id"`
	OrganizationID         uuid.UUID      `json:"organization_id"`
	ProjectID              uuid.UUID      `json:"project_id"`
	EnvironmentID          uuid.UUID      `json:"environment_id"`
	ServiceID              uuid.UUID      `json:"service_id"`
	InstanceID             string         `json:"instance_id"`
	Hostname               string         `json:"hostname"`
	ClientType             ClientType     `json:"client_type"`
	ClientVersion          string         `json:"client_version"`
	DeploymentVersion      string         `json:"deployment_version"`
	ActiveConfigVersion    int            `json:"active_config_version"`
	ActiveResourceVersions map[string]int `json:"active_resource_versions"`
	ActiveSecretVersions   map[string]int `json:"active_secret_versions"`
	BundleChecksum         string         `json:"bundle_checksum"`
	DriftStatus            DriftStatus    `json:"drift_status"`
	DriftReasons           []DriftReason  `json:"drift_reasons"`
	StartedAt              time.Time      `json:"started_at"`
	LastSeenAt             time.Time      `json:"last_seen_at"`
	DeregisteredAt         *time.Time     `json:"deregistered_at,omitempty"`
}

type ServiceRollout struct {
	ID                       uuid.UUID      `json:"id"`
	OrganizationID           uuid.UUID      `json:"organization_id"`
	ProjectID                uuid.UUID      `json:"project_id"`
	EnvironmentID            uuid.UUID      `json:"environment_id"`
	ChangeRequestID          uuid.UUID      `json:"change_request_id"`
	ServiceID                uuid.UUID      `json:"service_id"`
	ExpectedConfigVersion    int            `json:"expected_config_version"`
	ExpectedResourceVersions map[string]int `json:"expected_resource_versions"`
	ExpectedSecretVersions   map[string]int `json:"expected_secret_versions"`
	TotalInstances           int            `json:"total_instances"`
	UpdatedInstances         int            `json:"updated_instances"`
	DriftedInstances         int            `json:"drifted_instances"`
	StaleInstances           int            `json:"stale_instances"`
	Status                   RolloutStatus  `json:"status"`
	StartedAt                time.Time      `json:"started_at"`
	CompletedAt              *time.Time     `json:"completed_at,omitempty"`
	StalledAlertedAt         *time.Time     `json:"stalled_alerted_at,omitempty"`
	UpdatedAt                time.Time      `json:"updated_at"`
}

type ServiceRolloutView struct {
	ServiceRollout
	ServiceSlug          string              `json:"service_slug"`
	ServiceName          string              `json:"service_name"`
	ProgressPercentage   int                 `json:"progress_percentage"`
	DriftedInstancesList []InstanceHeartbeat `json:"drifted_instances_list"`
}

type FleetSummary struct {
	ProjectID             uuid.UUID             `json:"project_id"`
	ProjectSlug           string                `json:"project_slug"`
	ServiceID             uuid.UUID             `json:"service_id"`
	ServiceSlug           string                `json:"service_slug"`
	ServiceName           string                `json:"service_name"`
	EnvironmentID         uuid.UUID             `json:"environment_id"`
	EnvironmentSlug       string                `json:"environment_slug"`
	TotalInstances        int                   `json:"total_instances"`
	InSyncCount           int                   `json:"in_sync_count"`
	DriftedCount          int                   `json:"drifted_count"`
	StaleCount            int                   `json:"stale_count"`
	ExpectedVersionVector runtime.VersionVector `json:"expected_version_vector"`
	LatestETag            string                `json:"latest_etag"`
	Instances             []InstanceHeartbeat   `json:"instances"`
}

type HeartbeatCmd struct {
	Project                string         `json:"project"`
	Service                string         `json:"service"`
	Environment            string         `json:"environment"`
	Env                    string         `json:"env,omitempty"`
	InstanceID             string         `json:"instance_id"`
	Hostname               string         `json:"hostname"`
	ClientType             ClientType     `json:"client_type"`
	ClientVersion          string         `json:"client_version"`
	DeploymentVersion      string         `json:"deployment_version"`
	ActiveConfigVersion    int            `json:"active_config_version"`
	ActiveResourceVersions map[string]int `json:"active_resource_versions"`
	ActiveSecretVersions   map[string]int `json:"active_secret_versions"`
	BundleChecksum         string         `json:"bundle_checksum"`
}

func (c HeartbeatCmd) ResolvedEnvironment() string {
	if strings.TrimSpace(c.Environment) != "" {
		return strings.TrimSpace(c.Environment)
	}
	return strings.TrimSpace(c.Env)
}

func (c HeartbeatCmd) Validate() error {
	fields := make(map[string]string)
	if strings.TrimSpace(c.Project) == "" {
		fields["project"] = "is required"
	}
	if strings.TrimSpace(c.Service) == "" {
		fields["service"] = "is required"
	}
	if c.ResolvedEnvironment() == "" {
		fields["environment"] = "is required"
	}
	if strings.TrimSpace(c.InstanceID) == "" {
		fields["instance_id"] = "is required"
	}
	if !IsValidClientType(c.ClientType) {
		fields["client_type"] = "must be CLI, SDK_JS, SDK_GO, SDK_JAVA, or K8S_OPERATOR"
	}
	if c.ActiveConfigVersion < 0 {
		fields["active_config_version"] = "must be non-negative"
	}
	if len(fields) > 0 {
		return apperror.Validation("invalid heartbeat payload", fields)
	}
	return nil
}

type HeartbeatResponse struct {
	InstanceID     string        `json:"instance_id"`
	DriftStatus    DriftStatus   `json:"drift_status"`
	DriftReasons   []DriftReason `json:"drift_reasons"`
	LatestETag     string        `json:"latest_etag"`
	ReloadRequired bool          `json:"reload_required"`
}

type DeregisterCmd struct {
	Project     string `json:"project"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Env         string `json:"env,omitempty"`
	InstanceID  string `json:"instance_id"`
}

func (c DeregisterCmd) ResolvedEnvironment() string {
	if strings.TrimSpace(c.Environment) != "" {
		return strings.TrimSpace(c.Environment)
	}
	return strings.TrimSpace(c.Env)
}

func (c DeregisterCmd) Validate() error {
	fields := make(map[string]string)
	if strings.TrimSpace(c.Project) == "" {
		fields["project"] = "is required"
	}
	if strings.TrimSpace(c.Service) == "" {
		fields["service"] = "is required"
	}
	if c.ResolvedEnvironment() == "" {
		fields["environment"] = "is required"
	}
	if strings.TrimSpace(c.InstanceID) == "" {
		fields["instance_id"] = "is required"
	}
	if len(fields) > 0 {
		return apperror.Validation("invalid deregister payload", fields)
	}
	return nil
}

type ChangeRolloutInput struct {
	OrganizationID   uuid.UUID
	ProjectID        uuid.UUID
	EnvironmentID    uuid.UUID
	ChangeRequestID  uuid.UUID
	TargetType       string
	TargetID         uuid.UUID
	DirectServiceIDs []uuid.UUID
}

func CalculateRolloutPercentage(updatedInstances, activeInstances int) int {
	if activeInstances <= 0 {
		return 100
	}
	if updatedInstances <= 0 {
		return 0
	}
	pct := (updatedInstances * 100) / activeInstances
	if pct > 100 {
		return 100
	}
	return pct
}
