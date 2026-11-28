package change

import (
	"fmt"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
)

var allowedTransitions = map[ChangeStatus][]ChangeStatus{
	StatusDraft:           {StatusPendingApproval, StatusApproved, StatusCancelled},
	StatusPendingApproval: {StatusApproved, StatusRejected, StatusCancelled},
	StatusApproved:        {StatusApplying},
	StatusApplying:        {StatusApplied, StatusFailed},
	StatusApplied:         {StatusRolledBack},
	StatusRejected:        {},
	StatusFailed:          {},
	StatusRolledBack:      {},
	StatusCancelled:       {},
}

// CanTransition reports whether transitioning from current to next is permitted.
func CanTransition(current, next ChangeStatus) bool {
	validNexts, ok := allowedTransitions[current]
	if !ok {
		return false
	}
	for _, candidate := range validNexts {
		if candidate == next {
			return true
		}
	}
	return false
}

// ValidateTransition returns apperror.Conflict if transitioning from current to next is illegal.
func ValidateTransition(current, next ChangeStatus) error {
	if !CanTransition(current, next) {
		return apperror.Conflict(fmt.Sprintf("cannot transition change request from %s to %s", current, next))
	}
	return nil
}
