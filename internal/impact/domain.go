package impact

import (
	"time"

	"github.com/google/uuid"
)

const MaxTraversalDepth = 5

type ChangeTargetType string

const (
	TargetServiceConfig    ChangeTargetType = "SERVICE_CONFIG"
	TargetResourceMetadata ChangeTargetType = "RESOURCE_METADATA"
	TargetSecretRotation   ChangeTargetType = "SECRET_ROTATION"
)

// IsValidTargetType reports whether t is a supported change target type for impact analysis.
func IsValidTargetType(t ChangeTargetType) bool {
	switch t {
	case TargetServiceConfig, TargetResourceMetadata, TargetSecretRotation:
		return true
	default:
		return false
	}
}

type RiskLevel string

const (
	RiskLow      RiskLevel = "LOW"
	RiskMedium   RiskLevel = "MEDIUM"
	RiskHigh     RiskLevel = "HIGH"
	RiskCritical RiskLevel = "CRITICAL"
)

// RiskLevelFromScore maps a deterministic integer RiskScore to a RiskLevel tier.
func RiskLevelFromScore(score int) RiskLevel {
	switch {
	case score >= 80:
		return RiskCritical
	case score >= 50:
		return RiskHigh
	case score >= 20:
		return RiskMedium
	default:
		return RiskLow
	}
}

// AffectedServiceNode represents a microservice directly bound or transitively dependent on a changed target.
type AffectedServiceNode struct {
	ServiceID      uuid.UUID `json:"service_id"`
	Slug           string    `json:"slug"`
	Name           string    `json:"name"`
	OwnerTeamID    uuid.UUID `json:"owner_team_id"`
	OwnerTeamSlug  string    `json:"owner_team_slug"`
	OwnerTeamName  string    `json:"owner_team_name"`
	Distance       int       `json:"distance"`
	DependencyPath []string  `json:"dependency_path"`
	AccessMode     string    `json:"access_mode,omitempty"`
}

// AffectedTeamSummary aggregates all impacted service slugs owned by a single engineering team.
type AffectedTeamSummary struct {
	TeamID       uuid.UUID `json:"team_id"`
	TeamSlug     string    `json:"team_slug"`
	TeamName     string    `json:"team_name"`
	ServiceSlugs []string  `json:"service_slugs"`
}

// ImpactReport is the JSON-serializable blast-radius snapshot computed for a proposed change.
type ImpactReport struct {
	TargetType            ChangeTargetType      `json:"target_type"`
	TargetID              uuid.UUID             `json:"target_id"`
	TargetName            string                `json:"target_name"`
	EnvironmentID         uuid.UUID             `json:"environment_id"`
	EnvironmentSlug       string                `json:"environment_slug"`
	IsProduction          bool                  `json:"is_production"`
	DirectServices        []AffectedServiceNode `json:"direct_services"`
	TransitiveServices    []AffectedServiceNode `json:"transitive_services"`
	AffectedTeams         []AffectedTeamSummary `json:"affected_teams"`
	TotalAffectedServices int                   `json:"total_affected_services"`
	RiskScore             int                   `json:"risk_score"`
	RiskLevel             RiskLevel             `json:"risk_level"`
	ComputedAt            time.Time             `json:"computed_at"`
}

type AnalyzeInput struct {
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
	EnvironmentID  uuid.UUID
	TargetType     ChangeTargetType
	TargetID       uuid.UUID
}
