package access

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type GrantRoleCmd struct {
	SubjectType SubjectType `json:"subject_type"`
	SubjectID   uuid.UUID   `json:"subject_id"`
	RoleName    RoleName    `json:"role_name"`
	ScopeType   ScopeType   `json:"scope_type"`
	ScopeID     uuid.UUID   `json:"scope_id"`
	ExpiresAt   *time.Time  `json:"expires_at,omitempty"`
}

type ListBindingsFilter struct {
	ScopeType ScopeType `json:"scope_type"`
	ScopeID   uuid.UUID `json:"scope_id"`
}

type Service struct {
	repo       AccessRepository
	reqRepo    AccessRequestRepository
	authorizer *Authorizer
	auditSvc   *audit.Service
	outbox     OutboxEnqueuer
	txManager  *database.TxManager
}

func NewService(
	repo AccessRepository,
	authorizer *Authorizer,
	auditSvc *audit.Service,
	txManager *database.TxManager,
) *Service {
	return &Service{
		repo:       repo,
		authorizer: authorizer,
		auditSvc:   auditSvc,
		txManager:  txManager,
	}
}

// NewServiceWithTemporaryAccess constructs an access Service configured with AccessRequest and outbox persistence.
func NewServiceWithTemporaryAccess(
	repo AccessRepository,
	reqRepo AccessRequestRepository,
	authorizer *Authorizer,
	auditSvc *audit.Service,
	outbox OutboxEnqueuer,
	txManager *database.TxManager,
) *Service {
	return &Service{
		repo:       repo,
		reqRepo:    reqRepo,
		authorizer: authorizer,
		auditSvc:   auditSvc,
		outbox:     outbox,
		txManager:  txManager,
	}
}

func (s *Service) GrantRole(ctx context.Context, actor Actor, targetScope Scope, cmd GrantRoleCmd) (*RoleBinding, error) {
	fieldErrors := make(map[string]string)

	if !IsValidSubjectType(cmd.SubjectType) {
		fieldErrors["subject_type"] = "must be USER or TEAM"
	}
	if cmd.SubjectID == uuid.Nil {
		fieldErrors["subject_id"] = "is required"
	}
	if !IsValidRole(cmd.RoleName) {
		fieldErrors["role_name"] = "must be ORG_ADMIN, ENV_ADMIN, SERVICE_LEAD, DEVELOPER, or VIEWER"
	}
	if !IsValidScopeType(cmd.ScopeType) {
		fieldErrors["scope_type"] = "must be ORG, PROJECT, ENVIRONMENT, SERVICE, or RESOURCE"
	}
	if cmd.ScopeID == uuid.Nil {
		fieldErrors["scope_id"] = "is required"
	}
	if cmd.ExpiresAt != nil && !cmd.ExpiresAt.After(time.Now().UTC()) {
		fieldErrors["expires_at"] = "must be in the future"
	}

	if len(fieldErrors) > 0 {
		return nil, apperror.Validation("invalid grant command", fieldErrors)
	}

	if err := s.authorizer.Require(ctx, actor, VerbAccessManage, targetScope); err != nil {
		return nil, err
	}

	var grantedBy *uuid.UUID
	if actor.UserID != uuid.Nil {
		grantedBy = &actor.UserID
	}

	binding := &RoleBinding{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: actor.OrganizationID,
		SubjectType:    cmd.SubjectType,
		SubjectID:      cmd.SubjectID,
		RoleName:       cmd.RoleName,
		ScopeType:      cmd.ScopeType,
		ScopeID:        cmd.ScopeID,
		GrantedBy:      grantedBy,
		ExpiresAt:      cmd.ExpiresAt,
		CreatedAt:      time.Now().UTC().Truncate(time.Microsecond),
	}

	err := s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.Create(txCtx, binding); err != nil {
			return err
		}

		if s.auditSvc != nil {
			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.role_granted",
				TargetType:     audit.TargetTypeRoleBinding,
				TargetID:       binding.ID,
				Metadata: map[string]any{
					"subject_type": binding.SubjectType,
					"subject_id":   binding.SubjectID.String(),
					"role_name":    binding.RoleName,
					"scope_type":   binding.ScopeType,
					"scope_id":     binding.ScopeID.String(),
				},
			})
			if err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return binding, nil
}

func (s *Service) RevokeRole(ctx context.Context, actor Actor, targetScope Scope, bindingID uuid.UUID) error {
	if bindingID == uuid.Nil {
		return apperror.Validation("invalid revoke command", map[string]string{
			"binding_id": "is required",
		})
	}

	if err := s.authorizer.Require(ctx, actor, VerbAccessManage, targetScope); err != nil {
		return err
	}

	return s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.Delete(txCtx, actor.OrganizationID, bindingID); err != nil {
			return err
		}

		if s.auditSvc != nil {
			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.role_revoked",
				TargetType:     audit.TargetTypeRoleBinding,
				TargetID:       bindingID,
			})
			if err != nil {
				return err
			}
		}

		return nil
	})
}

func (s *Service) ListBindings(
	ctx context.Context,
	actor Actor,
	targetScope Scope,
	projectID uuid.UUID,
	filter ListBindingsFilter,
) ([]*RoleBinding, error) {
	if err := s.authorizer.Require(ctx, actor, VerbAccessRead, targetScope); err != nil {
		return nil, err
	}

	if filter.ScopeType != "" && filter.ScopeID != uuid.Nil {
		return s.repo.ListByScope(ctx, actor.OrganizationID, filter.ScopeType, filter.ScopeID)
	}

	return s.repo.ListByProject(ctx, actor.OrganizationID, projectID)
}

func (s *Service) InspectTargetAccess(ctx context.Context, actor Actor, targetScope Scope) (*TargetAccessInspection, error) {
	if err := s.authorizer.Require(ctx, actor, VerbAccessRead, targetScope); err != nil {
		return nil, err
	}

	ancestors := targetScope.Ancestors()
	bindings, err := s.repo.FindActiveBindingsForScopes(ctx, actor.OrganizationID, ancestors, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	inspection := &TargetAccessInspection{
		ScopeType:  targetScope.Type,
		ScopeID:    targetScope.ID,
		UserGrants: make([]EffectiveGrant, 0),
		TeamGrants: make([]EffectiveGrant, 0),
	}

	for _, b := range bindings {
		source := "Direct"
		if b.ScopeType != targetScope.Type || b.ScopeID != targetScope.ID {
			source = fmt.Sprintf("Inherited from %s", b.ScopeType)
		}

		grant := EffectiveGrant{
			BindingID:   b.ID,
			SubjectType: b.SubjectType,
			SubjectID:   b.SubjectID,
			RoleName:    b.RoleName,
			ScopeType:   b.ScopeType,
			ScopeID:     b.ScopeID,
			Source:      source,
			GrantedBy:   b.GrantedBy,
			ExpiresAt:   b.ExpiresAt,
			CreatedAt:   b.CreatedAt,
		}

		if b.SubjectType == SubjectUser {
			inspection.UserGrants = append(inspection.UserGrants, grant)
		} else if b.SubjectType == SubjectTeam {
			inspection.TeamGrants = append(inspection.TeamGrants, grant)
		}
	}

	return inspection, nil
}

type RequestAccessCmd struct {
	EnvironmentID   uuid.UUID `json:"environment_id"`
	ScopeType       ScopeType `json:"scope_type"`
	ScopeID         uuid.UUID `json:"scope_id"`
	RequestedRole   RoleName  `json:"requested_role"`
	DurationMinutes int       `json:"duration_minutes"`
	Reason          string    `json:"reason"`
}

type ReviewAccessCmd struct {
	Decision string `json:"decision"`
	Comment  string `json:"comment"`
}

type RevokeAccessCmd struct {
	Reason string `json:"reason"`
}

// RequestTemporaryAccess allows any authenticated organization member to request a time-boxed lease.
func (s *Service) RequestTemporaryAccess(
	ctx context.Context,
	actor Actor,
	projectID uuid.UUID,
	cmd RequestAccessCmd,
) (*AccessRequest, error) {
	if s.reqRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}
	if actor.OrganizationID == uuid.Nil || actor.UserID == uuid.Nil {
		return nil, apperror.Unauthorized("authentication required")
	}

	req, err := NewAccessRequest(
		actor.OrganizationID,
		projectID,
		cmd.EnvironmentID,
		actor.UserID,
		cmd.ScopeType,
		cmd.ScopeID,
		cmd.RequestedRole,
		cmd.DurationMinutes,
		cmd.Reason,
	)
	if err != nil {
		return nil, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.reqRepo.CreateRequest(txCtx, req); err != nil {
			return err
		}

		if s.auditSvc != nil {
			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.requested",
				TargetType:     auditTargetTypeForScope(req.ScopeType),
				TargetID:       req.ScopeID,
				EnvironmentID:  &req.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"access_request_id": req.ID.String(),
					"requested_role":    string(req.RequestedRole),
					"duration_minutes":  req.DurationMinutes,
					"scope_type":        string(req.ScopeType),
				},
			})
			if err != nil {
				return err
			}
		}

		return s.enqueueAccessOutbox(txCtx, req, "access.requested", &actor.UserID)
	})
	if err != nil {
		return nil, err
	}

	return req, nil
}

// ReviewTemporaryAccess approves or rejects a pending temporary access request (enforcing Separation of Duties).
func (s *Service) ReviewTemporaryAccess(
	ctx context.Context,
	actor Actor,
	projectID, reqID uuid.UUID,
	decision, comment string,
) (*AccessRequest, error) {
	if s.reqRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}

	normalizedDecision := strings.ToUpper(strings.TrimSpace(decision))
	if normalizedDecision != "APPROVED" && normalizedDecision != "REJECTED" {
		return nil, apperror.Validation("invalid review decision", map[string]string{
			"decision": "must be APPROVED or REJECTED",
		})
	}
	trimmedComment := strings.TrimSpace(comment)
	if normalizedDecision == "REJECTED" && trimmedComment == "" {
		return nil, apperror.Validation("rejection comment is required", map[string]string{
			"comment": "must not be empty when rejecting a temporary access request",
		})
	}

	req, err := s.reqRepo.GetRequestByID(ctx, actor.OrganizationID, projectID, reqID)
	if err != nil {
		return nil, err
	}

	targetScope := scopeForAccessRequest(req)
	if err := s.authorizer.Require(ctx, actor, VerbAccessApprove, targetScope); err != nil {
		return nil, err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := req.ValidateApproval(actor.UserID, now); err != nil {
		return nil, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		req.ReviewedBy = &actor.UserID
		req.ReviewComment = trimmedComment
		req.ReviewedAt = &now

		if normalizedDecision == "REJECTED" {
			req.Status = AccessRequestRejected
			if err := s.reqRepo.UpdateRequest(txCtx, req); err != nil {
				return err
			}
			if s.auditSvc != nil {
				if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
					OrganizationID: actor.OrganizationID,
					ActorUserID:    &actor.UserID,
					Action:         "access.rejected",
					TargetType:     auditTargetTypeForScope(req.ScopeType),
					TargetID:       req.ScopeID,
					EnvironmentID:  &req.EnvironmentID,
					IPAddress:      actor.ClientIP,
					Metadata: map[string]any{
						"access_request_id": req.ID.String(),
						"requester_user_id": req.RequesterUserID.String(),
						"comment":           trimmedComment,
					},
				}); err != nil {
					return err
				}
			}
			return s.enqueueAccessOutbox(txCtx, req, "access.rejected", &actor.UserID)
		}

		expiresAt := now.Add(time.Duration(req.DurationMinutes) * time.Minute)
		binding := &RoleBinding{
			ID:             uuid.Must(uuid.NewV7()),
			OrganizationID: req.OrganizationID,
			SubjectType:    SubjectUser,
			SubjectID:      req.RequesterUserID,
			RoleName:       req.RequestedRole,
			ScopeType:      req.ScopeType,
			ScopeID:        req.ScopeID,
			GrantedBy:      &actor.UserID,
			ExpiresAt:      &expiresAt,
			CreatedAt:      now,
		}
		if err := s.repo.Create(txCtx, binding); err != nil {
			return err
		}

		req.Status = AccessRequestActive
		req.RoleBindingID = &binding.ID
		req.ExpiresAt = &expiresAt
		if err := s.reqRepo.UpdateRequest(txCtx, req); err != nil {
			return err
		}

		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.granted",
				TargetType:     auditTargetTypeForScope(req.ScopeType),
				TargetID:       req.ScopeID,
				EnvironmentID:  &req.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"access_request_id": req.ID.String(),
					"role_binding_id":   binding.ID.String(),
					"requester_user_id": req.RequesterUserID.String(),
					"requested_role":    string(req.RequestedRole),
					"expires_at":        expiresAt.Format(time.RFC3339),
				},
			}); err != nil {
				return err
			}
		}

		return s.enqueueAccessOutbox(txCtx, req, "access.granted", &actor.UserID)
	})
	if err != nil {
		return nil, err
	}

	return req, nil
}

// RevokeTemporaryAccess immediately revokes an active time-boxed access lease before its scheduled expiry.
func (s *Service) RevokeTemporaryAccess(
	ctx context.Context,
	actor Actor,
	projectID, reqID uuid.UUID,
	reason string,
) (*AccessRequest, error) {
	if s.reqRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}

	req, err := s.reqRepo.GetRequestByID(ctx, actor.OrganizationID, projectID, reqID)
	if err != nil {
		return nil, err
	}

	if err := s.authorizer.Require(ctx, actor, VerbAccessManage, scopeForAccessRequest(req)); err != nil {
		return nil, err
	}

	if req.Status != AccessRequestActive {
		return nil, apperror.Conflict("only active temporary access leases can be revoked")
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	trimmedReason := strings.TrimSpace(reason)

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		var revokedBindingID string
		if req.RoleBindingID != nil {
			revokedBindingID = req.RoleBindingID.String()
			if err := s.repo.Delete(txCtx, req.OrganizationID, *req.RoleBindingID); err != nil && !apperror.HasCode(err, apperror.CodeNotFound) {
				return err
			}
		}

		req.Status = AccessRequestRevoked
		req.RevokedAt = &now
		req.RoleBindingID = nil
		if trimmedReason != "" {
			req.ReviewComment = trimmedReason
		}

		if err := s.reqRepo.UpdateRequest(txCtx, req); err != nil {
			return err
		}

		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.revoked",
				TargetType:     auditTargetTypeForScope(req.ScopeType),
				TargetID:       req.ScopeID,
				EnvironmentID:  &req.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"access_request_id": req.ID.String(),
					"role_binding_id":   revokedBindingID,
					"requester_user_id": req.RequesterUserID.String(),
					"reason":            trimmedReason,
				},
			}); err != nil {
				return err
			}
		}

		return s.enqueueAccessOutbox(txCtx, req, "access.revoked", &actor.UserID)
	})
	if err != nil {
		return nil, err
	}

	return req, nil
}

// ListAccessRequests lists temporary access requests in a project, requiring catalog.read.
func (s *Service) ListAccessRequests(
	ctx context.Context,
	actor Actor,
	projectID uuid.UUID,
	filter ListAccessRequestsFilter,
) ([]*AccessRequest, error) {
	if s.reqRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}

	scope := NewProjectScope(actor.OrganizationID, projectID)
	if filter.EnvironmentID != nil {
		scope = NewEnvironmentScope(actor.OrganizationID, projectID, *filter.EnvironmentID)
	}
	if err := s.authorizer.Require(ctx, actor, VerbCatalogRead, scope); err != nil {
		return nil, err
	}

	list, err := s.reqRepo.ListRequestsByProject(ctx, actor.OrganizationID, projectID, filter)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*AccessRequest{}
	}
	return list, nil
}

// ExpireOverdueLeases transitions ACTIVE leases whose expires_at <= now to EXPIRED,
// deletes their role_bindings rows, records system audit entries, and enqueues outbox notifications.
func (s *Service) ExpireOverdueLeases(ctx context.Context, now time.Time) (int, error) {
	if s.reqRepo == nil {
		return 0, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}

	expiredCount := 0
	err := s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		overdue, err := s.reqRepo.FindOverdueActiveRequests(txCtx, now, 100)
		if err != nil {
			return err
		}

		for _, req := range overdue {
			var expiredBindingID string
			if req.RoleBindingID != nil {
				expiredBindingID = req.RoleBindingID.String()
				if err := s.repo.Delete(txCtx, req.OrganizationID, *req.RoleBindingID); err != nil && !apperror.HasCode(err, apperror.CodeNotFound) {
					return err
				}
			}

			req.Status = AccessRequestExpired
			req.RoleBindingID = nil
			if err := s.reqRepo.UpdateRequest(txCtx, req); err != nil {
				return err
			}

			if s.auditSvc != nil {
				if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
					OrganizationID: req.OrganizationID,
					ActorType:      audit.ActorTypeSystem,
					Action:         "access.expired",
					TargetType:     auditTargetTypeForScope(req.ScopeType),
					TargetID:       req.ScopeID,
					EnvironmentID:  &req.EnvironmentID,
					Metadata: map[string]any{
						"access_request_id": req.ID.String(),
						"role_binding_id":   expiredBindingID,
						"requester_user_id": req.RequesterUserID.String(),
					},
				}); err != nil {
					return err
				}
			}

			if err := s.enqueueAccessOutbox(txCtx, req, "access.expired", nil); err != nil {
				return err
			}

			expiredCount++
		}

		return nil
	})
	if err != nil {
		return 0, err
	}

	return expiredCount, nil
}

func scopeForAccessRequest(req *AccessRequest) Scope {
	switch req.ScopeType {
	case ScopeResource:
		return NewResourceScope(req.OrganizationID, req.ProjectID, req.EnvironmentID, req.ScopeID)
	case ScopeService:
		return NewServiceScope(req.OrganizationID, req.ProjectID, req.EnvironmentID, req.ScopeID)
	default:
		return NewEnvironmentScope(req.OrganizationID, req.ProjectID, req.EnvironmentID)
	}
}

func auditTargetTypeForScope(st ScopeType) string {
	switch st {
	case ScopeResource:
		return audit.TargetTypeResource
	case ScopeService:
		return audit.TargetTypeService
	default:
		return audit.TargetTypeEnvironment
	}
}

func (s *Service) enqueueAccessOutbox(
	txCtx context.Context,
	req *AccessRequest,
	eventType string,
	actorUserID *uuid.UUID,
) error {
	if s.outbox == nil {
		return nil
	}

	actorStr := ""
	if actorUserID != nil {
		actorStr = actorUserID.String()
	}

	payload := map[string]any{
		"access_request_id": req.ID.String(),
		"requester_user_id": req.RequesterUserID.String(),
		"scope_type":        string(req.ScopeType),
		"scope_id":          req.ScopeID.String(),
		"requested_role":    string(req.RequestedRole),
		"duration_minutes":  req.DurationMinutes,
		"status":            string(req.Status),
		"actor_user_id":     actorStr,
	}
	if req.ExpiresAt != nil {
		payload["expires_at"] = req.ExpiresAt.Format(time.RFC3339)
	}

	return s.outbox.Enqueue(txCtx, OutboxEventInput{
		OrganizationID: req.OrganizationID,
		ProjectID:      &req.ProjectID,
		EnvironmentID:  &req.EnvironmentID,
		EventType:      eventType,
		Payload:        payload,
	})
}
