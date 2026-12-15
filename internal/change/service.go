package change

import (
	"context"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/approval"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/configitem"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/impact"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretref"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/telemetry"
	"github.com/google/uuid"
)

type ImpactAnalyzer interface {
	ComputeImpact(ctx context.Context, input impact.AnalyzeInput) (*impact.ImpactReport, error)
}

type ApprovalService interface {
	RecordDecision(ctx context.Context, orgID, changeRequestID, requesterUserID, approverUserID uuid.UUID, approverRole string, decision approval.DecisionType, comment string, allowSelfApproval bool) (*approval.ApprovalDecision, error)
	ListDecisionsForChange(ctx context.Context, orgID, changeRequestID uuid.UUID) ([]*approval.ApprovalDecision, error)
	CheckQuorumMet(ctx context.Context, orgID, changeRequestID uuid.UUID, requiredApprovals int) (*approval.ApprovalProgress, error)
}

type ConfigService interface {
	ApplyBatchMutations(ctx context.Context, actor access.Actor, projectID, serviceID, envID uuid.UUID, changeReqID *uuid.UUID, mutations []configitem.KeyMutation, reason string) ([]*configitem.ConfigItem, error)
	RollbackConfigVersion(ctx context.Context, actor access.Actor, projectID, configItemID uuid.UUID, targetVersion int, changeReqID *uuid.UUID, reason string) (*configitem.ConfigItem, error)
}

type ConfigReader interface {
	GetByKey(ctx context.Context, orgID, projectID, serviceID, envID uuid.UUID, key configitem.ConfigKey) (*configitem.ConfigItem, error)
}

type ResourceService interface {
	ApplyMetadataChange(ctx context.Context, orgID, projectID, resourceID uuid.UUID, patch map[string]any, replace bool) (*resource.Resource, map[string]any, error)
}

type SecretRefService interface {
	ExecuteRotation(ctx context.Context, actor access.Actor, projectID, secretRefID uuid.UUID, changeReqID *uuid.UUID) (*secretref.SecretRef, error)
}

type EnvironmentRepository interface {
	GetByID(ctx context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error)
}

type RolloutInitializer interface {
	InitializeRolloutsForChange(ctx context.Context, input telemetry.ChangeRolloutInput) error
}

type Service struct {
	repo           ChangeRequestRepository
	approvalSvc    ApprovalService
	impactAnalyzer ImpactAnalyzer
	configSvc      ConfigService
	configRepo     ConfigReader
	resSvc         ResourceService
	secRefSvc      SecretRefService
	envRepo        EnvironmentRepository
	authorizer     *access.Authorizer
	auditSvc       *audit.Service
	outbox         OutboxEnqueuer
	txManager      *database.TxManager
	telemetrySvc   RolloutInitializer
}

// NewService constructs a ChangeRequest application service with explicit dependencies.
func NewService(
	repo ChangeRequestRepository,
	approvalSvc ApprovalService,
	impactAnalyzer ImpactAnalyzer,
	configSvc ConfigService,
	configRepo ConfigReader,
	resSvc ResourceService,
	secRefSvc SecretRefService,
	envRepo EnvironmentRepository,
	authorizer *access.Authorizer,
	auditSvc *audit.Service,
	outbox OutboxEnqueuer,
	txManager *database.TxManager,
) *Service {
	return &Service{
		repo:           repo,
		approvalSvc:    approvalSvc,
		impactAnalyzer: impactAnalyzer,
		configSvc:      configSvc,
		configRepo:     configRepo,
		resSvc:         resSvc,
		secRefSvc:      secRefSvc,
		envRepo:        envRepo,
		authorizer:     authorizer,
		auditSvc:       auditSvc,
		outbox:         outbox,
		txManager:      txManager,
	}
}

func (s *Service) WithTelemetry(telemetrySvc RolloutInitializer) *Service {
	s.telemetrySvc = telemetrySvc
	return s
}

func (s *Service) PreviewImpact(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	cmd PreviewImpactCmd,
) (*impact.ImpactReport, error) {
	if cmd.EnvironmentID == uuid.Nil {
		return nil, apperror.Validation("environment_id is required", map[string]string{
			"environment_id": "must be a valid UUID",
		})
	}
	if err := cmd.ProposedChanges.Validate(cmd.TargetType); err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cmd.EnvironmentID, cmd.TargetType, cmd.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeRequest, scope); err != nil {
		return nil, err
	}

	return s.impactAnalyzer.ComputeImpact(ctx, impact.AnalyzeInput{
		OrganizationID: actor.OrganizationID,
		ProjectID:      projectID,
		EnvironmentID:  cmd.EnvironmentID,
		TargetType:     impact.ChangeTargetType(cmd.TargetType),
		TargetID:       cmd.TargetID,
	})
}

func (s *Service) CreateAndSubmit(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	idempotencyKey string,
	cmd CreateChangeCmd,
) (*ChangeRequest, bool, error) {
	if cmd.EnvironmentID == uuid.Nil {
		return nil, false, apperror.Validation("environment_id is required", map[string]string{
			"environment_id": "must be a valid UUID",
		})
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cmd.EnvironmentID, cmd.TargetType, cmd.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeRequest, scope); err != nil {
		return nil, false, err
	}

	if idempotencyKey != "" {
		existing, err := s.repo.GetByIdempotencyKey(ctx, actor.OrganizationID, idempotencyKey)
		if err == nil && existing != nil {
			if existing.ProjectID != projectID {
				return nil, false, apperror.Conflict("idempotency key belongs to another project")
			}
			decisions, _ := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, existing.ID)
			existing.Approvals = decisions
			return existing, true, nil
		}
		if err != nil && !apperror.HasCode(err, apperror.CodeNotFound) {
			return nil, false, err
		}
	}

	env, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, cmd.EnvironmentID)
	if err != nil {
		return nil, false, err
	}

	if err := cmd.ProposedChanges.Validate(cmd.TargetType); err != nil {
		return nil, false, err
	}

	report, err := s.impactAnalyzer.ComputeImpact(ctx, impact.AnalyzeInput{
		OrganizationID: actor.OrganizationID,
		ProjectID:      projectID,
		EnvironmentID:  cmd.EnvironmentID,
		TargetType:     impact.ChangeTargetType(cmd.TargetType),
		TargetID:       cmd.TargetID,
	})
	if err != nil {
		return nil, false, err
	}

	cr, err := NewChangeRequest(
		actor.OrganizationID,
		projectID,
		cmd.EnvironmentID,
		cmd.TargetType,
		cmd.TargetID,
		cmd.Title,
		cmd.Reason,
		cmd.ProposedChanges,
		report,
		env.RequiredApprovals,
		actor.UserID,
		idempotencyKey,
		cmd.SaveAsDraft,
	)
	if err != nil {
		return nil, false, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.Create(txCtx, cr); err != nil {
			return err
		}

		if err := s.recordAudit(txCtx, actor, cr, "change.created", map[string]any{
			"change_request_id": cr.ID.String(),
			"target_type":       string(cr.TargetType),
			"status":            string(cr.Status),
			"risk_level":        string(cr.RiskLevel),
			"risk_score":        cr.RiskScore,
		}); err != nil {
			return err
		}

		if cr.Status != StatusDraft {
			eventType := "change.requested"
			if cr.Status == StatusApproved {
				eventType = "change.approved"
			}
			if err := s.enqueueOutbox(txCtx, cr, eventType, actor.UserID); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return nil, false, err
	}

	cr.Approvals = []*approval.ApprovalDecision{}
	return cr, false, nil
}

func (s *Service) SubmitDraft(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
) (*ChangeRequest, error) {
	cr, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cr.EnvironmentID, cr.TargetType, cr.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeRequest, scope); err != nil {
		return nil, err
	}

	env, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, cr.EnvironmentID)
	if err != nil {
		return nil, err
	}

	report, err := s.impactAnalyzer.ComputeImpact(ctx, impact.AnalyzeInput{
		OrganizationID: actor.OrganizationID,
		ProjectID:      projectID,
		EnvironmentID:  cr.EnvironmentID,
		TargetType:     impact.ChangeTargetType(cr.TargetType),
		TargetID:       cr.TargetID,
	})
	if err != nil {
		return nil, err
	}

	requiredApprovals := env.RequiredApprovals
	if report.RiskLevel == impact.RiskCritical && requiredApprovals < 2 {
		requiredApprovals = 2
	}

	nextStatus := StatusPendingApproval
	eventType := "change.requested"
	if requiredApprovals == 0 {
		nextStatus = StatusApproved
		eventType = "change.approved"
	}

	if err := cr.CanTransitionTo(nextStatus); err != nil {
		return nil, err
	}

	cr.ImpactSnapshot = report
	cr.RiskLevel = report.RiskLevel
	cr.RiskScore = report.RiskScore
	cr.RequiredApprovals = requiredApprovals
	cr.Status = nextStatus

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.Update(txCtx, cr); err != nil {
			return err
		}
		if err := s.recordAudit(txCtx, actor, cr, "change.submitted", map[string]any{
			"change_request_id": cr.ID.String(),
			"status":            string(cr.Status),
		}); err != nil {
			return err
		}
		return s.enqueueOutbox(txCtx, cr, eventType, actor.UserID)
	})
	if err != nil {
		return nil, err
	}

	decisions, _ := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, cr.ID)
	cr.Approvals = decisions
	return cr, nil
}

func (s *Service) ListChangeRequests(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	filter ListFilter,
) ([]*ChangeRequest, error) {
	scope := access.NewProjectScope(actor.OrganizationID, projectID)
	if filter.EnvironmentID != nil {
		scope = access.NewEnvironmentScope(actor.OrganizationID, projectID, *filter.EnvironmentID)
	}
	if err := s.authorizer.Require(ctx, actor, access.VerbCatalogRead, scope); err != nil {
		return nil, err
	}

	list, err := s.repo.List(ctx, actor.OrganizationID, projectID, filter)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*ChangeRequest{}
	}
	return list, nil
}

func (s *Service) GetChangeRequest(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
) (*ChangeRequest, error) {
	cr, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cr.EnvironmentID, cr.TargetType, cr.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbCatalogRead, scope); err != nil {
		return nil, err
	}

	decisions, err := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, cr.ID)
	if err != nil {
		return nil, err
	}
	cr.Approvals = decisions
	return cr, nil
}

func (s *Service) RecordApprovalDecision(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
	decision approval.DecisionType,
	comment string,
) (*ChangeRequest, error) {
	cr, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cr.EnvironmentID, cr.TargetType, cr.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeApprove, scope); err != nil {
		return nil, err
	}

	if cr.Status != StatusPendingApproval {
		return nil, apperror.Conflict("decisions can only be recorded while change request is PENDING_APPROVAL")
	}

	if err := cr.ValidateApprover(actor.UserID, false); err != nil {
		return nil, err
	}

	approverRole, err := s.authorizer.ResolveEffectiveRole(ctx, actor, scope)
	if err != nil {
		return nil, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if _, err := s.approvalSvc.RecordDecision(
			txCtx,
			actor.OrganizationID,
			cr.ID,
			cr.RequestedBy,
			actor.UserID,
			string(approverRole),
			decision,
			comment,
			false,
		); err != nil {
			return err
		}

		if decision == approval.DecisionRejected {
			if err := cr.CanTransitionTo(StatusRejected); err != nil {
				return err
			}
			cr.Status = StatusRejected
			if err := s.repo.Update(txCtx, cr); err != nil {
				return err
			}
			if err := s.recordAudit(txCtx, actor, cr, "change.rejected", map[string]any{
				"change_request_id": cr.ID.String(),
				"comment":           strings.TrimSpace(comment),
			}); err != nil {
				return err
			}
			return s.enqueueOutbox(txCtx, cr, "change.rejected", actor.UserID)
		}

		progress, err := s.approvalSvc.CheckQuorumMet(txCtx, actor.OrganizationID, cr.ID, cr.RequiredApprovals)
		if err != nil {
			return err
		}
		if progress.QuorumMet {
			if err := cr.CanTransitionTo(StatusApproved); err != nil {
				return err
			}
			cr.Status = StatusApproved
			if err := s.repo.Update(txCtx, cr); err != nil {
				return err
			}
			if err := s.recordAudit(txCtx, actor, cr, "change.approved", map[string]any{
				"change_request_id": cr.ID.String(),
				"approved_count":    progress.ApprovedCount,
				"required":          cr.RequiredApprovals,
			}); err != nil {
				return err
			}
			return s.enqueueOutbox(txCtx, cr, "change.approved", actor.UserID)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	decisions, _ := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, cr.ID)
	cr.Approvals = decisions
	return cr, nil
}

func (s *Service) ApplyChangeRequest(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
) (*ChangeRequest, error) {
	cr, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cr.EnvironmentID, cr.TargetType, cr.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeApply, scope); err != nil {
		return nil, err
	}

	if err := cr.CanTransitionTo(StatusApplying); err != nil {
		return nil, err
	}

	// Transition to APPLYING before executing mutations.
	cr.Status = StatusApplying
	if err := s.repo.Update(ctx, cr); err != nil {
		return nil, err
	}

	applyErr := s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.executeTargetMutation(txCtx, actor, projectID, cr); err != nil {
			return err
		}

		if err := cr.CanTransitionTo(StatusApplied); err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		cr.Status = StatusApplied
		cr.AppliedBy = &actor.UserID
		cr.AppliedAt = &now
		cr.FailureReason = ""

		if err := s.repo.Update(txCtx, cr); err != nil {
			return err
		}

		if s.telemetrySvc != nil {
			if err := s.telemetrySvc.InitializeRolloutsForChange(txCtx, buildRolloutInput(cr)); err != nil {
				return err
			}
		}

		if err := s.recordAudit(txCtx, actor, cr, "change.applied", map[string]any{
			"change_request_id": cr.ID.String(),
			"target_type":       string(cr.TargetType),
		}); err != nil {
			return err
		}

		return s.enqueueOutbox(txCtx, cr, "change.applied", actor.UserID)
	})
	if applyErr != nil {
		cr.Status = StatusFailed
		cr.FailureReason = applyErr.Error()
		_ = s.repo.Update(ctx, cr)
		return nil, applyErr
	}

	decisions, _ := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, cr.ID)
	cr.Approvals = decisions
	return cr, nil
}

func (s *Service) executeTargetMutation(
	txCtx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	cr *ChangeRequest,
) error {
	switch cr.TargetType {
	case TargetServiceConfig:
		rollbackRefs := make([]AppliedConfigRollbackRef, 0, len(cr.ProposedChanges.ConfigMutations))
		for _, m := range cr.ProposedChanges.ConfigMutations {
			key, err := configitem.NewConfigKey(m.Key)
			if err != nil {
				return err
			}
			existing, err := s.configRepo.GetByKey(txCtx, actor.OrganizationID, projectID, cr.TargetID, cr.EnvironmentID, key)
			if err == nil && existing != nil {
				rollbackRefs = append(rollbackRefs, AppliedConfigRollbackRef{
					ConfigItemID:          existing.ID,
					ConfigKey:             key.String(),
					PreviousVersionNumber: existing.CurrentVersionNumber,
					WasCreated:            false,
				})
			} else if apperror.HasCode(err, apperror.CodeNotFound) {
				rollbackRefs = append(rollbackRefs, AppliedConfigRollbackRef{
					ConfigKey:  key.String(),
					WasCreated: true,
				})
			} else if err != nil {
				return err
			}
		}

		appliedItems, err := s.configSvc.ApplyBatchMutations(
			txCtx,
			actor,
			projectID,
			cr.TargetID,
			cr.EnvironmentID,
			&cr.ID,
			cr.ProposedChanges.ConfigMutations,
			cr.Reason,
		)
		if err != nil {
			return err
		}
		for i := range rollbackRefs {
			if rollbackRefs[i].ConfigItemID == uuid.Nil && i < len(appliedItems) {
				rollbackRefs[i].ConfigItemID = appliedItems[i].ID
			}
		}
		cr.ProposedChanges.AppliedConfigRefs = rollbackRefs
		return nil

	case TargetResourceMetadata:
		_, previousMeta, err := s.resSvc.ApplyMetadataChange(
			txCtx,
			actor.OrganizationID,
			projectID,
			cr.TargetID,
			cr.ProposedChanges.MetadataPatch,
			false,
		)
		if err != nil {
			return err
		}
		cr.ProposedChanges.PreviousResourceMetadata = previousMeta
		return nil

	case TargetSecretRotation:
		_, err := s.secRefSvc.ExecuteRotation(
			txCtx,
			actor,
			projectID,
			*cr.ProposedChanges.RotateSecretRefID,
			&cr.ID,
		)
		return err

	default:
		return apperror.Validation("unsupported target type", map[string]string{
			"target_type": "must be SERVICE_CONFIG, RESOURCE_METADATA, or SECRET_ROTATION",
		})
	}
}

func (s *Service) RollbackChangeRequest(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
	reason string,
) (*ChangeRequest, error) {
	cr, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cr.EnvironmentID, cr.TargetType, cr.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeApply, scope); err != nil {
		return nil, err
	}

	if err := cr.CanTransitionTo(StatusRolledBack); err != nil {
		return nil, err
	}
	if cr.TargetType == TargetSecretRotation {
		return nil, apperror.Conflict("secret rotations cannot be rolled back automatically; submit a new rotation change request")
	}

	trimmedReason := strings.TrimSpace(reason)
	if trimmedReason == "" {
		trimmedReason = "Rollback of change request " + cr.ID.String()
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		switch cr.TargetType {
		case TargetServiceConfig:
			for _, ref := range cr.ProposedChanges.AppliedConfigRefs {
				if ref.WasCreated {
					if _, err := s.configSvc.ApplyBatchMutations(
						txCtx,
						actor,
						projectID,
						cr.TargetID,
						cr.EnvironmentID,
						&cr.ID,
						[]configitem.KeyMutation{{Key: ref.ConfigKey, Delete: true}},
						trimmedReason,
					); err != nil {
						return err
					}
					continue
				}
				if _, err := s.configSvc.RollbackConfigVersion(
					txCtx,
					actor,
					projectID,
					ref.ConfigItemID,
					ref.PreviousVersionNumber,
					&cr.ID,
					trimmedReason,
				); err != nil {
					return err
				}
			}
		case TargetResourceMetadata:
			if _, _, err := s.resSvc.ApplyMetadataChange(
				txCtx,
				actor.OrganizationID,
				projectID,
				cr.TargetID,
				cr.ProposedChanges.PreviousResourceMetadata,
				true,
			); err != nil {
				return err
			}
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		cr.Status = StatusRolledBack
		cr.RolledBackBy = &actor.UserID
		cr.RolledBackAt = &now

		if err := s.repo.Update(txCtx, cr); err != nil {
			return err
		}

		if err := s.recordAudit(txCtx, actor, cr, "change.rolled_back", map[string]any{
			"change_request_id": cr.ID.String(),
			"reason":            trimmedReason,
		}); err != nil {
			return err
		}

		return s.enqueueOutbox(txCtx, cr, "change.rolled_back", actor.UserID)
	})
	if err != nil {
		return nil, err
	}

	decisions, _ := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, cr.ID)
	cr.Approvals = decisions
	return cr, nil
}

func (s *Service) CancelChangeRequest(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
) (*ChangeRequest, error) {
	cr, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForTarget(actor.OrganizationID, projectID, cr.EnvironmentID, cr.TargetType, cr.TargetID)
	if err := s.authorizer.Require(ctx, actor, access.VerbChangeRequest, scope); err != nil {
		return nil, err
	}

	if cr.RequestedBy != actor.UserID && !actor.IsSuperAdmin {
		return nil, apperror.Forbidden("only the requester or an organization admin can cancel this change request")
	}

	if err := cr.CanTransitionTo(StatusCancelled); err != nil {
		return nil, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		cr.Status = StatusCancelled
		if err := s.repo.Update(txCtx, cr); err != nil {
			return err
		}
		return s.recordAudit(txCtx, actor, cr, "change.cancelled", map[string]any{
			"change_request_id": cr.ID.String(),
		})
	})
	if err != nil {
		return nil, err
	}

	decisions, _ := s.approvalSvc.ListDecisionsForChange(ctx, actor.OrganizationID, cr.ID)
	cr.Approvals = decisions
	return cr, nil
}

func (s *Service) recordAudit(
	txCtx context.Context,
	actor access.Actor,
	cr *ChangeRequest,
	action string,
	metadata map[string]any,
) error {
	if s.auditSvc == nil {
		return nil
	}

	targetType := audit.TargetTypeService
	targetID := cr.TargetID
	if cr.TargetType == TargetResourceMetadata || cr.TargetType == TargetSecretRotation {
		targetType = audit.TargetTypeResource
		if cr.TargetType == TargetSecretRotation {
			targetType = audit.TargetTypeEnvironment
			targetID = cr.EnvironmentID
		}
	}

	_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
		OrganizationID: actor.OrganizationID,
		ActorUserID:    &actor.UserID,
		Action:         action,
		TargetType:     targetType,
		TargetID:       targetID,
		EnvironmentID:  &cr.EnvironmentID,
		IPAddress:      actor.ClientIP,
		Metadata:       metadata,
	})
	return err
}

func (s *Service) enqueueOutbox(
	txCtx context.Context,
	cr *ChangeRequest,
	eventType string,
	actorUserID uuid.UUID,
) error {
	if s.outbox == nil {
		return nil
	}

	payload := map[string]any{
		"change_request_id": cr.ID.String(),
		"title":             cr.Title,
		"reason":            cr.Reason,
		"status":            string(cr.Status),
		"target_type":       string(cr.TargetType),
		"target_id":         cr.TargetID.String(),
		"risk_level":        string(cr.RiskLevel),
		"risk_score":        cr.RiskScore,
		"actor_user_id":     actorUserID.String(),
		"requested_by":      cr.RequestedBy.String(),
		"impact_snapshot":   cr.ImpactSnapshot,
	}

	return s.outbox.Enqueue(txCtx, OutboxEventInput{
		OrganizationID: cr.OrganizationID,
		ProjectID:      &cr.ProjectID,
		EnvironmentID:  &cr.EnvironmentID,
		EventType:      eventType,
		Payload:        payload,
	})
}

func scopeForTarget(orgID, projectID, envID uuid.UUID, targetType ChangeTargetType, targetID uuid.UUID) access.Scope {
	switch targetType {
	case TargetServiceConfig:
		if targetID != uuid.Nil {
			return access.NewServiceScope(orgID, projectID, envID, targetID)
		}
	case TargetResourceMetadata:
		if targetID != uuid.Nil {
			return access.NewResourceScope(orgID, projectID, envID, targetID)
		}
	}
	return access.NewEnvironmentScope(orgID, projectID, envID)
}

func buildRolloutInput(cr *ChangeRequest) telemetry.ChangeRolloutInput {
	var serviceIDs []uuid.UUID
	if cr.ImpactSnapshot != nil {
		serviceIDs = make([]uuid.UUID, 0, len(cr.ImpactSnapshot.DirectServices))
		for _, svc := range cr.ImpactSnapshot.DirectServices {
			serviceIDs = append(serviceIDs, svc.ServiceID)
		}
	}
	return telemetry.ChangeRolloutInput{
		OrganizationID:   cr.OrganizationID,
		ProjectID:        cr.ProjectID,
		EnvironmentID:    cr.EnvironmentID,
		ChangeRequestID:  cr.ID,
		TargetType:       string(cr.TargetType),
		TargetID:         cr.TargetID,
		DirectServiceIDs: serviceIDs,
	}
}
