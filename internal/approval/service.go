package approval

import (
	"context"

	"github.com/google/uuid"
)

type Service struct {
	repo ApprovalRepository
}

// NewService constructs an approval Service.
func NewService(repo ApprovalRepository) *Service {
	return &Service{repo: repo}
}

// RecordDecision validates and persists a single reviewer's decision.
func (s *Service) RecordDecision(
	ctx context.Context,
	orgID, changeRequestID, requesterUserID, approverUserID uuid.UUID,
	approverRole string,
	decision DecisionType,
	comment string,
	allowSelfApproval bool,
) (*ApprovalDecision, error) {
	d, err := NewApprovalDecision(
		orgID,
		changeRequestID,
		requesterUserID,
		approverUserID,
		approverRole,
		decision,
		comment,
		allowSelfApproval,
	)
	if err != nil {
		return nil, err
	}

	if err := s.repo.Create(ctx, d); err != nil {
		return nil, err
	}

	return d, nil
}

// ListDecisionsForChange returns all recorded decisions for a ChangeRequest.
func (s *Service) ListDecisionsForChange(ctx context.Context, orgID, changeRequestID uuid.UUID) ([]*ApprovalDecision, error) {
	decisions, err := s.repo.ListByChangeRequest(ctx, orgID, changeRequestID)
	if err != nil {
		return nil, err
	}
	if decisions == nil {
		decisions = []*ApprovalDecision{}
	}
	return decisions, nil
}

// CheckQuorumMet evaluates all decisions on a ChangeRequest against requiredApprovals.
func (s *Service) CheckQuorumMet(ctx context.Context, orgID, changeRequestID uuid.UUID, requiredApprovals int) (*ApprovalProgress, error) {
	decisions, err := s.ListDecisionsForChange(ctx, orgID, changeRequestID)
	if err != nil {
		return nil, err
	}

	progress := &ApprovalProgress{
		RequiredApprovals: requiredApprovals,
	}

	for _, d := range decisions {
		switch d.Decision {
		case DecisionApproved:
			progress.ApprovedCount++
		case DecisionRejected:
			progress.RejectedCount++
			progress.Rejected = true
		}
	}

	progress.QuorumMet = !progress.Rejected && progress.ApprovedCount >= requiredApprovals
	return progress, nil
}
