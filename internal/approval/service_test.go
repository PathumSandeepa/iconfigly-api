package approval

import (
	"context"
	"testing"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type memoryApprovalRepo struct {
	decisions []*ApprovalDecision
}

func (m *memoryApprovalRepo) Create(_ context.Context, d *ApprovalDecision) error {
	for _, ex := range m.decisions {
		if ex.ChangeRequestID == d.ChangeRequestID && ex.ApproverUserID == d.ApproverUserID {
			return apperror.Conflict("reviewer has already submitted a decision for this change request")
		}
	}
	cp := *d
	m.decisions = append(m.decisions, &cp)
	return nil
}

func (m *memoryApprovalRepo) ListByChangeRequest(_ context.Context, orgID, changeRequestID uuid.UUID) ([]*ApprovalDecision, error) {
	var out []*ApprovalDecision
	for _, d := range m.decisions {
		if d.OrganizationID == orgID && d.ChangeRequestID == changeRequestID {
			cp := *d
			out = append(out, &cp)
		}
	}
	return out, nil
}

func TestApprovalDecisionSeparationOfDutiesAndValidation(t *testing.T) {
	orgID := uuid.New()
	changeID := uuid.New()
	requesterID := uuid.New()
	reviewerID := uuid.New()

	// Self-approval or self-rejection is blocked with SEPARATION_OF_DUTIES.
	if _, err := NewApprovalDecision(orgID, changeID, requesterID, requesterID, "ORG_ADMIN", DecisionApproved, "self", false); !apperror.HasCode(err, apperror.CodeSeparationOfDuties) {
		t.Fatalf("expected SEPARATION_OF_DUTIES, got %v", err)
	}

	// Rejection requires a non-empty comment.
	if _, err := NewApprovalDecision(orgID, changeID, requesterID, reviewerID, "SERVICE_LEAD", DecisionRejected, "   ", false); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected VALIDATION_FAILED for empty rejection comment, got %v", err)
	}

	// Invalid decision type rejected.
	if _, err := NewApprovalDecision(orgID, changeID, requesterID, reviewerID, "SERVICE_LEAD", DecisionType("ABSTAIN"), "ok", false); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected VALIDATION_FAILED for invalid decision, got %v", err)
	}
}

func TestApprovalServiceQuorumAndDuplicateVotePrevention(t *testing.T) {
	ctx := context.Background()
	svc := NewService(&memoryApprovalRepo{})

	orgID := uuid.New()
	changeID := uuid.New()
	requesterID := uuid.New()
	approver1 := uuid.New()
	approver2 := uuid.New()

	if _, err := svc.RecordDecision(ctx, orgID, changeID, requesterID, approver1, "SERVICE_LEAD", DecisionApproved, "lgtm", false); err != nil {
		t.Fatalf("record approval 1: %v", err)
	}

	// Duplicate vote by approver1 is rejected with 409 Conflict.
	if _, err := svc.RecordDecision(ctx, orgID, changeID, requesterID, approver1, "SERVICE_LEAD", DecisionApproved, "again", false); !apperror.HasCode(err, apperror.CodeConflict) {
		t.Fatalf("expected CONFLICT on duplicate vote, got %v", err)
	}

	// Quorum 1/2 -> not yet met.
	prog, err := svc.CheckQuorumMet(ctx, orgID, changeID, 2)
	if err != nil {
		t.Fatalf("check quorum 1/2: %v", err)
	}
	if prog.QuorumMet || prog.ApprovedCount != 1 {
		t.Fatalf("expected 1/2 approved and QuorumMet=false, got %+v", prog)
	}

	// Second distinct approver meets quorum 2/2.
	if _, err := svc.RecordDecision(ctx, orgID, changeID, requesterID, approver2, "ENV_ADMIN", DecisionApproved, "verified", false); err != nil {
		t.Fatalf("record approval 2: %v", err)
	}
	prog, err = svc.CheckQuorumMet(ctx, orgID, changeID, 2)
	if err != nil {
		t.Fatalf("check quorum 2/2: %v", err)
	}
	if !prog.QuorumMet || prog.ApprovedCount != 2 || prog.Rejected {
		t.Fatalf("expected QuorumMet=true, got %+v", prog)
	}

	// Rejection marks Rejected=true and QuorumMet=false.
	change2ID := uuid.New()
	if _, err := svc.RecordDecision(ctx, orgID, change2ID, requesterID, approver1, "SERVICE_LEAD", DecisionRejected, "unsafe window", false); err != nil {
		t.Fatalf("record rejection: %v", err)
	}
	prog2, err := svc.CheckQuorumMet(ctx, orgID, change2ID, 1)
	if err != nil {
		t.Fatalf("check quorum rejected: %v", err)
	}
	if prog2.QuorumMet || !prog2.Rejected || prog2.RejectedCount != 1 {
		t.Fatalf("expected Rejected=true and QuorumMet=false, got %+v", prog2)
	}
}
