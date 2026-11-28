package approval

import (
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type DecisionType string

const (
	DecisionApproved DecisionType = "APPROVED"
	DecisionRejected DecisionType = "REJECTED"
)

// IsValidDecision reports whether d is a supported approval decision.
func IsValidDecision(d DecisionType) bool {
	return d == DecisionApproved || d == DecisionRejected
}

// ApprovalDecision represents a single reviewer's vote on a ChangeRequest.
type ApprovalDecision struct {
	ID              uuid.UUID    `json:"id"`
	OrganizationID  uuid.UUID    `json:"organization_id"`
	ChangeRequestID uuid.UUID    `json:"change_request_id"`
	ApproverUserID  uuid.UUID    `json:"approver_user_id"`
	ApproverRole    string       `json:"approver_role"`
	Decision        DecisionType `json:"decision"`
	Comment         string       `json:"comment"`
	DecidedAt       time.Time    `json:"decided_at"`
}

// ApprovalProgress summarizes approval quorum state for a ChangeRequest.
type ApprovalProgress struct {
	RequiredApprovals int  `json:"required_approvals"`
	ApprovedCount     int  `json:"approved_count"`
	RejectedCount     int  `json:"rejected_count"`
	QuorumMet         bool `json:"quorum_met"`
	Rejected          bool `json:"rejected"`
}

// NewApprovalDecision validates Separation of Duties and rejection comment invariants.
func NewApprovalDecision(
	orgID, changeRequestID, requesterUserID, approverUserID uuid.UUID,
	approverRole string,
	decision DecisionType,
	comment string,
	allowSelfApproval bool,
) (*ApprovalDecision, error) {
	if !allowSelfApproval && requesterUserID == approverUserID {
		return nil, apperror.SeparationOfDuties("separation of duties prohibits approving or rejecting your own change request")
	}
	if !IsValidDecision(decision) {
		return nil, apperror.Validation("invalid approval decision", map[string]string{
			"decision": "must be APPROVED or REJECTED",
		})
	}

	trimmedComment := strings.TrimSpace(comment)
	if decision == DecisionRejected && trimmedComment == "" {
		return nil, apperror.Validation("rejection comment is required", map[string]string{
			"comment": "must not be empty when rejecting a change request",
		})
	}

	role := strings.TrimSpace(approverRole)
	if role == "" {
		role = "ORG_ADMIN"
	}

	return &ApprovalDecision{
		ID:              uuid.Must(uuid.NewV7()),
		OrganizationID:  orgID,
		ChangeRequestID: changeRequestID,
		ApproverUserID:  approverUserID,
		ApproverRole:    role,
		Decision:        decision,
		Comment:         trimmedComment,
		DecidedAt:       time.Now().UTC().Truncate(time.Microsecond),
	}, nil
}
