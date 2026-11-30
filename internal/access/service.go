package access

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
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

type providerRouter interface {
	ForType(providerType string) (secretprovider.SecretProvider, error)
}

type Service struct {
	repo                 AccessRepository
	reqRepo              AccessRequestRepository
	leaseStore           DynamicLeaseStore
	breakGlassRepo       BreakGlassRepository
	breakGlassMaxMinutes int
	secretProvider       secretprovider.SecretProvider
	authorizer           *Authorizer
	auditSvc             *audit.Service
	outbox               OutboxEnqueuer
	txManager            *database.TxManager
}

func NewService(
	repo AccessRepository,
	authorizer *Authorizer,
	auditSvc *audit.Service,
	txManager *database.TxManager,
) *Service {
	return &Service{
		repo:                 repo,
		breakGlassMaxMinutes: defaultBreakGlassMaxMinutes,
		authorizer:           authorizer,
		auditSvc:             auditSvc,
		txManager:            txManager,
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
	var store DynamicLeaseStore
	if ls, ok := reqRepo.(DynamicLeaseStore); ok {
		store = ls
	}
	var bgRepo BreakGlassRepository
	if bg, ok := reqRepo.(BreakGlassRepository); ok {
		bgRepo = bg
	}
	return &Service{
		repo:                 repo,
		reqRepo:              reqRepo,
		leaseStore:           store,
		breakGlassRepo:       bgRepo,
		breakGlassMaxMinutes: defaultBreakGlassMaxMinutes,
		authorizer:           authorizer,
		auditSvc:             auditSvc,
		outbox:               outbox,
		txManager:            txManager,
	}
}

// WithBreakGlass configures the BreakGlassRepository and max Break-Glass lease duration cap.
func (s *Service) WithBreakGlass(repo BreakGlassRepository, maxMinutes int) *Service {
	if repo != nil {
		s.breakGlassRepo = repo
	}
	if maxMinutes > 0 && maxMinutes <= defaultBreakGlassMaxMinutes {
		s.breakGlassMaxMinutes = maxMinutes
	}
	return s
}

// WithDynamicLeases attaches a SecretProvider (or ProviderRegistry) and DynamicLeaseStore
// for dynamic database credential issuance and OpenBao lease revocation.
func (s *Service) WithDynamicLeases(provider secretprovider.SecretProvider, store DynamicLeaseStore) *Service {
	s.secretProvider = provider
	if store != nil {
		s.leaseStore = store
	}
	return s
}

func (s *Service) secretProviderFor(providerType string) (secretprovider.SecretProvider, error) {
	if s.secretProvider == nil {
		return nil, apperror.Internal(fmt.Errorf("secret provider not configured"))
	}
	if router, ok := s.secretProvider.(providerRouter); ok {
		return router.ForType(providerType)
	}
	return s.secretProvider, nil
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

	s.revokeLinkedDynamicLeases(ctx, req.OrganizationID, req.ID, "REVOKED", now)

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
	var expiredReqIDs []struct {
		orgID uuid.UUID
		reqID uuid.UUID
	}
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

			expiredReqIDs = append(expiredReqIDs, struct {
				orgID uuid.UUID
				reqID uuid.UUID
			}{orgID: req.OrganizationID, reqID: req.ID})
			expiredCount++
		}

		return nil
	})
	if err != nil {
		return 0, err
	}

	for _, item := range expiredReqIDs {
		s.revokeLinkedDynamicLeases(ctx, item.orgID, item.reqID, "EXPIRED", now)
	}

	return expiredCount, nil
}

// IssueDynamicCredentialsForAccess issues a short-lived OpenBao database credential lease
// for an active Temporary Access Request belonging to the authenticated requester.
func (s *Service) IssueDynamicCredentialsForAccess(
	ctx context.Context,
	actor Actor,
	projectID, reqID uuid.UUID,
) (*EphemeralCredentialsDTO, error) {
	if s.reqRepo == nil || s.leaseStore == nil || s.secretProvider == nil {
		return nil, apperror.Internal(fmt.Errorf("dynamic credential dependencies not configured"))
	}

	req, err := s.reqRepo.GetRequestByID(ctx, actor.OrganizationID, projectID, reqID)
	if err != nil {
		return nil, err
	}

	if actor.UserID != req.RequesterUserID {
		return nil, apperror.Forbidden("only the access request owner may retrieve dynamic database credentials")
	}
	if req.Status != AccessRequestActive || req.ExpiresAt == nil {
		return nil, apperror.Conflict("temporary access request must be ACTIVE to issue dynamic credentials")
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	remainingTTL := req.ExpiresAt.Sub(now)
	if remainingTTL <= 0 {
		return nil, apperror.Conflict("temporary access request has already expired")
	}
	if req.ScopeType != ScopeResource {
		return nil, apperror.Validation("dynamic database credentials require a RESOURCE-scoped access request", map[string]string{
			"scope_type": "must be RESOURCE",
		})
	}

	refs, err := s.leaseStore.FindDynamicSecretRefsForResource(ctx, req.OrganizationID, req.ProjectID, req.EnvironmentID, req.ScopeID)
	if err != nil {
		return nil, err
	}
	selectedRef, err := selectDynamicSecretRef(refs, req.RequestedRole)
	if err != nil {
		return nil, err
	}

	effectiveTTL := remainingTTL
	if selectedRef.MaxLeaseTTLSeconds > 0 {
		maxDur := time.Duration(selectedRef.MaxLeaseTTLSeconds) * time.Second
		if effectiveTTL > maxDur {
			effectiveTTL = maxDur
		}
	}

	prov, err := s.secretProviderFor(selectedRef.ProviderType)
	if err != nil {
		return nil, err
	}
	dynLease, err := prov.IssueDynamicLease(ctx, selectedRef.SecretURI, effectiveTTL)
	if err != nil {
		return nil, err
	}

	leaseExpiresAt := *req.ExpiresAt
	if !dynLease.ExpiresAt.IsZero() && dynLease.ExpiresAt.Before(leaseExpiresAt) {
		leaseExpiresAt = dynLease.ExpiresAt
	}
	ttlSeconds := dynLease.TTLSeconds
	if ttlSeconds <= 0 {
		ttlSeconds = max(int(effectiveTTL.Seconds()), 1)
	}

	record := &SecretLeaseRecord{
		ID:                uuid.Must(uuid.NewV7()),
		OrganizationID:    req.OrganizationID,
		ProjectID:         req.ProjectID,
		EnvironmentID:     req.EnvironmentID,
		AccessRequestID:   &req.ID,
		SecretRefID:       selectedRef.ID,
		UserID:            actor.UserID,
		ProviderType:      selectedRef.ProviderType,
		OpenBaoLeaseID:    dynLease.LeaseID,
		EphemeralUsername: dynLease.Username,
		LeaseTTLSeconds:   ttlSeconds,
		Status:            "ACTIVE",
		IssuedAt:          now,
		ExpiresAt:         leaseExpiresAt,
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.leaseStore.CreateSecretLease(txCtx, record); err != nil {
			return err
		}
		req.SecretLeaseID = &dynLease.LeaseID
		if err := s.reqRepo.UpdateRequest(txCtx, req); err != nil {
			return err
		}
		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.dynamic_lease_issued",
				TargetType:     audit.TargetTypeResource,
				TargetID:       req.ScopeID,
				EnvironmentID:  &req.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: redact.SanitizeMap(map[string]any{
					"access_request_id":  req.ID.String(),
					"secret_lease_id":    record.ID.String(),
					"openbao_lease_id":   record.OpenBaoLeaseID,
					"ephemeral_username": record.EphemeralUsername,
					"secret_ref_id":      selectedRef.ID.String(),
					"expires_at":         leaseExpiresAt.Format(time.RFC3339),
				}),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// Best-effort cleanup in OpenBao if control-plane persistence failed.
		_ = prov.RevokeLease(ctx, dynLease.LeaseID)
		return nil, err
	}

	connCmd := fmt.Sprintf("psql \"postgres://%s:<password>@%s:%d/%s?sslmode=disable\"",
		dynLease.Username, selectedRef.ResourceHost, selectedRef.ResourcePort, selectedRef.ResourceDatabase)

	return &EphemeralCredentialsDTO{
		LeaseID:           dynLease.LeaseID,
		SecretLeaseID:     record.ID,
		Username:          dynLease.Username,
		Password:          dynLease.Password.Expose(),
		Host:              selectedRef.ResourceHost,
		Port:              selectedRef.ResourcePort,
		DatabaseName:      selectedRef.ResourceDatabase,
		TTLSeconds:        ttlSeconds,
		ExpiresAt:         leaseExpiresAt,
		ConnectionCommand: connCmd,
	}, nil
}

// RetryFailedLeaseRevocations sweeps overdue ACTIVE and REVOCATION_FAILED secret_leases
// and guarantees OpenBao revokes and drops the ephemeral SQL user.
func (s *Service) RetryFailedLeaseRevocations(ctx context.Context, now time.Time) (int, error) {
	if s.leaseStore == nil || s.secretProvider == nil {
		return 0, nil
	}

	leases, err := s.leaseStore.ListLeasesNeedingRevocation(ctx, now, 100)
	if err != nil {
		return 0, err
	}

	revokedCount := 0
	for _, lease := range leases {
		finalStatus := "REVOKED"
		if !lease.ExpiresAt.After(now) {
			finalStatus = "EXPIRED"
		}
		if s.revokeStoredLease(ctx, lease, finalStatus, now) {
			revokedCount++
		}
	}

	return revokedCount, nil
}

func (s *Service) revokeLinkedDynamicLeases(ctx context.Context, orgID, accessRequestID uuid.UUID, finalStatus string, revokedAt time.Time) {
	if s.leaseStore == nil || s.secretProvider == nil {
		return
	}
	leases, err := s.leaseStore.ListActiveLeasesByAccessRequest(ctx, orgID, accessRequestID)
	if err != nil {
		return
	}
	for _, lease := range leases {
		s.revokeStoredLease(ctx, lease, finalStatus, revokedAt)
	}
}

func (s *Service) revokeStoredLease(ctx context.Context, lease *SecretLeaseRecord, finalStatus string, revokedAt time.Time) bool {
	prov, err := s.secretProviderFor(lease.ProviderType)
	if err != nil {
		_ = s.leaseStore.MarkSecretLeaseRevocationFailed(ctx, lease.ID, err.Error())
		return false
	}

	if err := prov.RevokeLease(ctx, lease.OpenBaoLeaseID); err != nil {
		_ = s.leaseStore.MarkSecretLeaseRevocationFailed(ctx, lease.ID, err.Error())
		return false
	}

	if err := s.leaseStore.MarkSecretLeaseRevoked(ctx, lease.ID, finalStatus, revokedAt); err != nil {
		return false
	}

	if s.auditSvc != nil {
		_ = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: lease.OrganizationID,
				ActorType:      audit.ActorTypeSystem,
				Action:         "access.dynamic_lease_revoked",
				TargetType:     audit.TargetTypeResource,
				TargetID:       lease.SecretRefID,
				EnvironmentID:  &lease.EnvironmentID,
				Metadata: redact.SanitizeMap(map[string]any{
					"secret_lease_id":    lease.ID.String(),
					"openbao_lease_id":   lease.OpenBaoLeaseID,
					"ephemeral_username": lease.EphemeralUsername,
					"final_status":       finalStatus,
				}),
			})
			return err
		})
	}

	return true
}

func selectDynamicSecretRef(refs []DynamicSecretRefInfo, role RoleName) (DynamicSecretRefInfo, error) {
	if len(refs) == 0 {
		return DynamicSecretRefInfo{}, apperror.NotFound("dynamic database secret reference for resource")
	}

	wantReadOnly := role == RoleViewer
	for _, ref := range refs {
		haystack := strings.ToLower(ref.DynamicRoleName + " " + ref.SecretURI)
		isRO := strings.Contains(haystack, "readonly") || strings.Contains(haystack, "read-only") || strings.HasSuffix(strings.ToLower(ref.DynamicRoleName), "_ro")
		isRW := strings.Contains(haystack, "readwrite") || strings.Contains(haystack, "read-write") || strings.HasSuffix(strings.ToLower(ref.DynamicRoleName), "_rw")
		if wantReadOnly && isRO {
			return ref, nil
		}
		if !wantReadOnly && isRW {
			return ref, nil
		}
	}

	return refs[0], nil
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
	if req.IsBreakGlass {
		payload["is_break_glass"] = true
		payload["incident_ticket_id"] = req.IncidentTicketID
		payload["severity"] = "CRITICAL"
	}

	return s.outbox.Enqueue(txCtx, OutboxEventInput{
		OrganizationID: req.OrganizationID,
		ProjectID:      &req.ProjectID,
		EnvironmentID:  &req.EnvironmentID,
		EventType:      eventType,
		Payload:        payload,
	})
}

// TriggerBreakGlassAccess activates an audited, strictly time-capped (<= 60m) emergency access lease,
// rate-limited to 2 activations per user per 24h, firing a CRITICAL alert and queuing post-incident review.
func (s *Service) TriggerBreakGlassAccess(
	ctx context.Context,
	actor Actor,
	projectID uuid.UUID,
	cmd BreakGlassAccessCmd,
) (*AccessRequest, error) {
	if s.reqRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	req, err := NewBreakGlassAccessRequest(
		actor.OrganizationID,
		projectID,
		cmd.EnvironmentID,
		actor.UserID,
		cmd.ScopeType,
		cmd.ScopeID,
		cmd.RequestedRole,
		cmd.DurationMinutes,
		s.breakGlassMaxMinutes,
		cmd.IncidentTicketID,
		cmd.Reason,
		now,
	)
	if err != nil {
		return nil, err
	}

	targetScope := scopeForAccessRequest(req)
	if err := s.authorizer.Require(ctx, actor, VerbAccessBreakGlass, targetScope); err != nil {
		return nil, err
	}

	if s.breakGlassRepo != nil {
		recentCount, err := s.breakGlassRepo.CountRecentBreakGlassByUser(ctx, actor.OrganizationID, actor.UserID, now.Add(-24*time.Hour))
		if err != nil {
			return nil, err
		}
		if recentCount >= maxBreakGlassPer24Hours {
			return nil, apperror.RateLimited("break-glass emergency access is limited to 2 activations per 24 hours")
		}
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		binding := &RoleBinding{
			ID:             uuid.Must(uuid.NewV7()),
			OrganizationID: req.OrganizationID,
			SubjectType:    SubjectUser,
			SubjectID:      req.RequesterUserID,
			RoleName:       req.RequestedRole,
			ScopeType:      req.ScopeType,
			ScopeID:        req.ScopeID,
			GrantedBy:      &actor.UserID,
			ExpiresAt:      req.ExpiresAt,
			CreatedAt:      now,
		}
		if err := s.repo.Create(txCtx, binding); err != nil {
			return err
		}

		req.RoleBindingID = &binding.ID
		if err := s.reqRepo.CreateRequest(txCtx, req); err != nil {
			return err
		}

		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.break_glass_activated",
				TargetType:     auditTargetTypeForScope(req.ScopeType),
				TargetID:       req.ScopeID,
				EnvironmentID:  &req.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: redact.SanitizeMap(map[string]any{
					"access_request_id":  req.ID.String(),
					"role_binding_id":    binding.ID.String(),
					"incident_ticket_id": req.IncidentTicketID,
					"requested_role":     string(req.RequestedRole),
					"duration_minutes":   req.DurationMinutes,
					"expires_at":         req.ExpiresAt.Format(time.RFC3339),
				}),
			}); err != nil {
				return err
			}
		}

		return s.enqueueAccessOutbox(txCtx, req, "access.break_glass", &actor.UserID)
	})
	if err != nil {
		return nil, err
	}

	return req, nil
}

// GetBreakGlassAuditWindow returns all audit_logs actions performed by the requester during a Break-Glass window.
func (s *Service) GetBreakGlassAuditWindow(
	ctx context.Context,
	actor Actor,
	projectID, reqID uuid.UUID,
) ([]*audit.AuditEntry, error) {
	if s.reqRepo == nil || s.breakGlassRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("break-glass repository not configured"))
	}

	req, err := s.reqRepo.GetRequestByID(ctx, actor.OrganizationID, projectID, reqID)
	if err != nil {
		return nil, err
	}
	if !req.IsBreakGlass {
		return nil, apperror.Validation("audit window is only available for break-glass sessions", map[string]string{
			"reqID": "is not a break-glass access request",
		})
	}

	if err := s.authorizer.Require(ctx, actor, VerbAccessPostIncidentReview, scopeForAccessRequest(req)); err != nil {
		return nil, err
	}

	windowEnd := time.Now().UTC().Truncate(time.Microsecond)
	if req.ExpiresAt != nil && req.ExpiresAt.Before(windowEnd) {
		windowEnd = *req.ExpiresAt
	}
	if req.RevokedAt != nil && req.RevokedAt.Before(windowEnd) {
		windowEnd = *req.RevokedAt
	}

	entries, err := s.breakGlassRepo.ListAuditEntriesInWindow(ctx, actor.OrganizationID, req.RequesterUserID, req.CreatedAt, windowEnd)
	if err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []*audit.AuditEntry{}
	}
	return entries, nil
}

// SubmitPostIncidentReview records an authorized admin's post-incident review sign-off (REVIEWED or FLAGGED)
// while enforcing Separation of Duties (reviewer != requester).
func (s *Service) SubmitPostIncidentReview(
	ctx context.Context,
	actor Actor,
	projectID, reqID uuid.UUID,
	status PostIncidentStatus,
	notes string,
) (*AccessRequest, error) {
	if s.reqRepo == nil {
		return nil, apperror.Internal(fmt.Errorf("access request repository not configured"))
	}

	normalizedStatus := PostIncidentStatus(strings.ToUpper(strings.TrimSpace(string(status))))
	if normalizedStatus != PostIncidentReviewed && normalizedStatus != PostIncidentFlagged {
		return nil, apperror.Validation("invalid post-incident review status", map[string]string{
			"status": "must be REVIEWED or FLAGGED",
		})
	}
	trimmedNotes := strings.TrimSpace(notes)
	if trimmedNotes == "" {
		return nil, apperror.Validation("post-incident review notes are required", map[string]string{
			"notes": "must not be empty",
		})
	}

	req, err := s.reqRepo.GetRequestByID(ctx, actor.OrganizationID, projectID, reqID)
	if err != nil {
		return nil, err
	}
	if !req.IsBreakGlass {
		return nil, apperror.Validation("post-incident review applies only to break-glass sessions", map[string]string{
			"reqID": "is not a break-glass access request",
		})
	}

	if err := s.authorizer.Require(ctx, actor, VerbAccessPostIncidentReview, scopeForAccessRequest(req)); err != nil {
		return nil, err
	}
	if actor.UserID == req.RequesterUserID {
		return nil, apperror.SeparationOfDuties("separation of duties prohibits reviewing your own break-glass session")
	}
	if req.PostIncidentStatus != PostIncidentPendingReview {
		return nil, apperror.Conflict("this break-glass session has already been reviewed")
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		req.PostIncidentStatus = normalizedStatus
		req.PostIncidentNotes = trimmedNotes
		req.PostIncidentReviewedBy = &actor.UserID
		req.PostIncidentReviewedAt = &now
		if err := s.reqRepo.UpdateRequest(txCtx, req); err != nil {
			return err
		}

		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "access.break_glass_reviewed",
				TargetType:     auditTargetTypeForScope(req.ScopeType),
				TargetID:       req.ScopeID,
				EnvironmentID:  &req.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: redact.SanitizeMap(map[string]any{
					"access_request_id":    req.ID.String(),
					"incident_ticket_id":   req.IncidentTicketID,
					"post_incident_status": string(req.PostIncidentStatus),
					"requester_user_id":    req.RequesterUserID.String(),
				}),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return req, nil
}
