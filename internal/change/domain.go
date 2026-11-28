package change

import (
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/approval"
	"github.com/PathumSandeepa/iconfigly-api/internal/configitem"
	"github.com/PathumSandeepa/iconfigly-api/internal/impact"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type ChangeStatus string

const (
	StatusDraft           ChangeStatus = "DRAFT"
	StatusPendingApproval ChangeStatus = "PENDING_APPROVAL"
	StatusApproved        ChangeStatus = "APPROVED"
	StatusRejected        ChangeStatus = "REJECTED"
	StatusApplying        ChangeStatus = "APPLYING"
	StatusApplied         ChangeStatus = "APPLIED"
	StatusFailed          ChangeStatus = "FAILED"
	StatusRolledBack      ChangeStatus = "ROLLED_BACK"
	StatusCancelled       ChangeStatus = "CANCELLED"
)

// IsValidChangeStatus reports whether s is a valid ChangeRequest status.
func IsValidChangeStatus(s ChangeStatus) bool {
	switch s {
	case StatusDraft, StatusPendingApproval, StatusApproved, StatusRejected,
		StatusApplying, StatusApplied, StatusFailed, StatusRolledBack, StatusCancelled:
		return true
	default:
		return false
	}
}

type ChangeTargetType string

const (
	TargetServiceConfig    ChangeTargetType = "SERVICE_CONFIG"
	TargetResourceMetadata ChangeTargetType = "RESOURCE_METADATA"
	TargetSecretRotation   ChangeTargetType = "SECRET_ROTATION"
)

// IsValidTargetType reports whether t is a supported ChangeRequest target type.
func IsValidTargetType(t ChangeTargetType) bool {
	switch t {
	case TargetServiceConfig, TargetResourceMetadata, TargetSecretRotation:
		return true
	default:
		return false
	}
}

// AppliedConfigRollbackRef records pre-change config state so an applied SERVICE_CONFIG
// change request can be rolled back cleanly as a forward version.
type AppliedConfigRollbackRef struct {
	ConfigItemID          uuid.UUID `json:"config_item_id"`
	ConfigKey             string    `json:"config_key"`
	PreviousVersionNumber int       `json:"previous_version_number"`
	WasCreated            bool      `json:"was_created"`
}

// ProposedChangePayload holds the typed mutation payload for a ChangeRequest.
type ProposedChangePayload struct {
	ConfigMutations          []configitem.KeyMutation   `json:"config_mutations,omitempty"`
	MetadataPatch            map[string]any             `json:"metadata_patch,omitempty"`
	RotateSecretRefID        *uuid.UUID                 `json:"rotate_secret_ref_id,omitempty"`
	PreviousResourceMetadata map[string]any             `json:"previous_resource_metadata,omitempty"`
	AppliedConfigRefs        []AppliedConfigRollbackRef `json:"applied_config_refs,omitempty"`
}

// Validate verifies that ProposedChangePayload matches the declared targetType and contains no secret leakage.
func (p ProposedChangePayload) Validate(targetType ChangeTargetType) error {
	switch targetType {
	case TargetServiceConfig:
		if len(p.ConfigMutations) == 0 {
			return apperror.Validation("config mutations are required for SERVICE_CONFIG change requests", map[string]string{
				"proposed_changes.config_mutations": "must contain at least one key mutation",
			})
		}
		for _, m := range p.ConfigMutations {
			if _, err := configitem.NewConfigKey(m.Key); err != nil {
				return err
			}
			if !m.Delete {
				vt := m.ValueType
				if vt == "" {
					vt = configitem.ValueTypeString
				}
				if err := configitem.ValidateValue(vt, m.Value); err != nil {
					return err
				}
			}
		}
		return nil

	case TargetResourceMetadata:
		if len(p.MetadataPatch) == 0 {
			return apperror.Validation("metadata patch is required for RESOURCE_METADATA change requests", map[string]string{
				"proposed_changes.metadata_patch": "must not be empty",
			})
		}
		return resource.ValidateConnectionMetadata(p.MetadataPatch)

	case TargetSecretRotation:
		if p.RotateSecretRefID == nil || *p.RotateSecretRefID == uuid.Nil {
			return apperror.Validation("rotate_secret_ref_id is required for SECRET_ROTATION change requests", map[string]string{
				"proposed_changes.rotate_secret_ref_id": "must be a valid UUID",
			})
		}
		return nil

	default:
		return apperror.Validation("unsupported change target type", map[string]string{
			"target_type": "must be SERVICE_CONFIG, RESOURCE_METADATA, or SECRET_ROTATION",
		})
	}
}

// ChangeRequest is the aggregate root governing configuration, resource metadata, and secret rotation changes.
type ChangeRequest struct {
	ID                      uuid.UUID                    `json:"id"`
	OrganizationID          uuid.UUID                    `json:"organization_id"`
	ProjectID               uuid.UUID                    `json:"project_id"`
	EnvironmentID           uuid.UUID                    `json:"environment_id"`
	TargetType              ChangeTargetType             `json:"target_type"`
	TargetID                uuid.UUID                    `json:"target_id"`
	Title                   string                       `json:"title"`
	Reason                  string                       `json:"reason"`
	Status                  ChangeStatus                 `json:"status"`
	RiskLevel               impact.RiskLevel             `json:"risk_level"`
	RiskScore               int                          `json:"risk_score"`
	ProposedChanges         ProposedChangePayload        `json:"proposed_changes"`
	ImpactSnapshot          *impact.ImpactReport         `json:"impact_snapshot"`
	RequiredApprovals       int                          `json:"required_approvals"`
	RequestedBy             uuid.UUID                    `json:"requested_by"`
	AppliedBy               *uuid.UUID                   `json:"applied_by,omitempty"`
	AppliedAt               *time.Time                   `json:"applied_at,omitempty"`
	RolledBackBy            *uuid.UUID                   `json:"rolled_back_by,omitempty"`
	RolledBackAt            *time.Time                   `json:"rolled_back_at,omitempty"`
	RollbackChangeRequestID *uuid.UUID                   `json:"rollback_change_request_id,omitempty"`
	FailureReason           string                       `json:"failure_reason,omitempty"`
	IdempotencyKey          string                       `json:"idempotency_key"`
	CreatedAt               time.Time                    `json:"created_at"`
	UpdatedAt               time.Time                    `json:"updated_at"`
	Approvals               []*approval.ApprovalDecision `json:"approvals,omitempty"`
}

// CanTransitionTo validates whether the ChangeRequest can move to next according to the state machine.
func (c *ChangeRequest) CanTransitionTo(next ChangeStatus) error {
	return ValidateTransition(c.Status, next)
}

// ValidateApprover enforces Separation of Duties (ADR-017): approver cannot be requester.
func (c *ChangeRequest) ValidateApprover(approverID uuid.UUID, allowSelfApproval bool) error {
	if !allowSelfApproval && c.RequestedBy == approverID {
		return apperror.SeparationOfDuties("separation of duties requires a different authorized reviewer to approve or reject this change request")
	}
	return nil
}

// NewChangeRequest constructs and validates a ChangeRequest aggregate.
func NewChangeRequest(
	orgID, projectID, envID uuid.UUID,
	targetType ChangeTargetType,
	targetID uuid.UUID,
	title, reason string,
	payload ProposedChangePayload,
	report *impact.ImpactReport,
	requiredApprovals int,
	requestedBy uuid.UUID,
	idempotencyKey string,
	saveAsDraft bool,
) (*ChangeRequest, error) {
	trimmedTitle := strings.TrimSpace(title)
	if len(trimmedTitle) < 3 || len(trimmedTitle) > 200 {
		return nil, apperror.Validation("invalid change request title", map[string]string{
			"title": "must be between 3 and 200 characters",
		})
	}

	trimmedReason := strings.TrimSpace(reason)
	if len(trimmedReason) < 3 || len(trimmedReason) > 2000 {
		return nil, apperror.Validation("invalid change request reason", map[string]string{
			"reason": "must be between 3 and 2000 characters",
		})
	}

	if targetID == uuid.Nil {
		return nil, apperror.Validation("target_id is required", map[string]string{
			"target_id": "must be a valid UUID",
		})
	}

	if err := payload.Validate(targetType); err != nil {
		return nil, err
	}

	if requiredApprovals < 0 {
		requiredApprovals = 0
	}

	riskLevel := impact.RiskLow
	riskScore := 0
	if report != nil {
		riskLevel = report.RiskLevel
		riskScore = report.RiskScore
		// Escalate CRITICAL risk requests to at least 2 approvals even on lower-tier environments.
		if riskLevel == impact.RiskCritical && requiredApprovals < 2 {
			requiredApprovals = 2
		}
	}

	status := StatusPendingApproval
	if saveAsDraft {
		status = StatusDraft
	} else if requiredApprovals == 0 {
		status = StatusApproved
	}

	if idempotencyKey == "" {
		idempotencyKey = uuid.Must(uuid.NewV7()).String()
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return &ChangeRequest{
		ID:                uuid.Must(uuid.NewV7()),
		OrganizationID:    orgID,
		ProjectID:         projectID,
		EnvironmentID:     envID,
		TargetType:        targetType,
		TargetID:          targetID,
		Title:             trimmedTitle,
		Reason:            trimmedReason,
		Status:            status,
		RiskLevel:         riskLevel,
		RiskScore:         riskScore,
		ProposedChanges:   payload,
		ImpactSnapshot:    report,
		RequiredApprovals: requiredApprovals,
		RequestedBy:       requestedBy,
		IdempotencyKey:    idempotencyKey,
		CreatedAt:         now,
		UpdatedAt:         now,
	}, nil
}

type PreviewImpactCmd struct {
	EnvironmentID   uuid.UUID             `json:"environment_id"`
	TargetType      ChangeTargetType      `json:"target_type"`
	TargetID        uuid.UUID             `json:"target_id"`
	ProposedChanges ProposedChangePayload `json:"proposed_changes"`
}

type CreateChangeCmd struct {
	EnvironmentID   uuid.UUID             `json:"environment_id"`
	TargetType      ChangeTargetType      `json:"target_type"`
	TargetID        uuid.UUID             `json:"target_id"`
	Title           string                `json:"title"`
	Reason          string                `json:"reason"`
	ProposedChanges ProposedChangePayload `json:"proposed_changes"`
	SaveAsDraft     bool                  `json:"save_as_draft"`
}

type DecisionCmd struct {
	Decision approval.DecisionType `json:"decision"`
	Comment  string                `json:"comment"`
}

type RollbackCmd struct {
	Reason string `json:"reason"`
}

type ListFilter struct {
	EnvironmentID *uuid.UUID
	Status        *ChangeStatus
	TargetID      *uuid.UUID
}
