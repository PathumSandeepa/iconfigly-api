package telemetry

import (
	"context"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/runtime"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
	"github.com/google/uuid"
)

type Authorizer interface {
	Require(ctx context.Context, actor access.Actor, verb access.PermissionVerb, targetScope access.Scope) error
}

type TxRunner interface {
	WithTx(ctx context.Context, fn func(context.Context) error) error
}

type AuditRecorder interface {
	Record(ctx context.Context, cmd audit.RecordCmd) (*audit.AuditEntry, error)
}

type Service struct {
	repo        TelemetryRepository
	runtimeRepo RuntimeReader
	authorizer  Authorizer
	outbox      OutboxEnqueuer
	txManager   TxRunner
	auditSvc    AuditRecorder
}

func NewService(
	repo TelemetryRepository,
	runtimeRepo RuntimeReader,
	authorizer Authorizer,
	outbox OutboxEnqueuer,
	txManager TxRunner,
) *Service {
	return &Service{
		repo:        repo,
		runtimeRepo: runtimeRepo,
		authorizer:  authorizer,
		outbox:      outbox,
		txManager:   txManager,
	}
}

func (s *Service) WithAuditService(auditSvc AuditRecorder) *Service {
	s.auditSvc = auditSvc
	return s
}

func (s *Service) runTx(ctx context.Context, fn func(context.Context) error) error {
	if s.txManager == nil {
		return fn(ctx)
	}
	return s.txManager.WithTx(ctx, fn)
}

func (s *Service) RecordHeartbeat(
	ctx context.Context,
	actor access.Actor,
	cmd HeartbeatCmd,
) (*HeartbeatResponse, error) {
	if err := cmd.Validate(); err != nil {
		return nil, err
	}

	target, err := s.runtimeRepo.ResolveTarget(
		ctx,
		actor.OrganizationID,
		strings.TrimSpace(cmd.Project),
		strings.TrimSpace(cmd.Service),
		cmd.ResolvedEnvironment(),
	)
	if err != nil {
		return nil, err
	}

	serviceScope := access.NewServiceScope(actor.OrganizationID, target.ProjectID, target.EnvironmentID, target.ServiceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbTelemetryWrite, serviceScope); err != nil {
		return nil, err
	}

	expectedVV, err := s.runtimeRepo.GetVersionVector(ctx, actor.OrganizationID, target.ProjectID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, err
	}
	latestETag := runtime.ComputeVersionVectorETag(target.ServiceID, target.EnvironmentID, expectedVV)

	actualVV := runtime.VersionVector{
		ConfigVersion:    cmd.ActiveConfigVersion,
		ResourceVersions: cmd.ActiveResourceVersions,
		SecretVersions:   cmd.ActiveSecretVersions,
	}
	driftStatus, driftReasons := EvaluateDrift(expectedVV, actualVV)

	clientVersion := strings.TrimSpace(cmd.ClientVersion)
	if clientVersion == "" {
		clientVersion = "1.0.0"
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	hb := &InstanceHeartbeat{
		OrganizationID:         actor.OrganizationID,
		ProjectID:              target.ProjectID,
		EnvironmentID:          target.EnvironmentID,
		ServiceID:              target.ServiceID,
		InstanceID:             strings.TrimSpace(cmd.InstanceID),
		Hostname:               strings.TrimSpace(cmd.Hostname),
		ClientType:             cmd.ClientType,
		ClientVersion:          clientVersion,
		DeploymentVersion:      strings.TrimSpace(cmd.DeploymentVersion),
		ActiveConfigVersion:    cmd.ActiveConfigVersion,
		ActiveResourceVersions: actualVV.ResourceVersions,
		ActiveSecretVersions:   actualVV.SecretVersions,
		BundleChecksum:         strings.TrimSpace(cmd.BundleChecksum),
		DriftStatus:            driftStatus,
		DriftReasons:           driftReasons,
		StartedAt:              now,
		LastSeenAt:             now,
	}

	if err := s.runTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.UpsertHeartbeat(txCtx, hb); err != nil {
			return err
		}
		return s.reconcileInProgressRollout(txCtx, actor.OrganizationID, target.ServiceID, target.EnvironmentID, now)
	}); err != nil {
		return nil, err
	}

	return &HeartbeatResponse{
		InstanceID:     hb.InstanceID,
		DriftStatus:    driftStatus,
		DriftReasons:   driftReasons,
		LatestETag:     latestETag,
		ReloadRequired: driftStatus == DriftDrifted,
	}, nil
}

func (s *Service) DeregisterInstance(
	ctx context.Context,
	actor access.Actor,
	cmd DeregisterCmd,
) error {
	if err := cmd.Validate(); err != nil {
		return err
	}

	target, err := s.runtimeRepo.ResolveTarget(
		ctx,
		actor.OrganizationID,
		strings.TrimSpace(cmd.Project),
		strings.TrimSpace(cmd.Service),
		cmd.ResolvedEnvironment(),
	)
	if err != nil {
		return err
	}

	serviceScope := access.NewServiceScope(actor.OrganizationID, target.ProjectID, target.EnvironmentID, target.ServiceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbTelemetryWrite, serviceScope); err != nil {
		return err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return s.runTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.MarkInstanceDeregistered(txCtx, actor.OrganizationID, target.ServiceID, target.EnvironmentID, strings.TrimSpace(cmd.InstanceID), now); err != nil {
			return err
		}
		return s.reconcileInProgressRollout(txCtx, actor.OrganizationID, target.ServiceID, target.EnvironmentID, now)
	})
}

func (s *Service) InitializeRolloutsForChange(ctx context.Context, input ChangeRolloutInput) error {
	serviceIDs := uniqueServiceIDs(input)
	if len(serviceIDs) == 0 {
		return nil
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, serviceID := range serviceIDs {
		expectedVV, err := s.runtimeRepo.GetVersionVector(ctx, input.OrganizationID, input.ProjectID, serviceID, input.EnvironmentID)
		if err != nil {
			return err
		}

		if err := s.repo.SupersedeInProgressRollouts(ctx, input.OrganizationID, serviceID, input.EnvironmentID, now); err != nil {
			return err
		}

		heartbeats, err := s.repo.ListActiveHeartbeats(ctx, input.OrganizationID, serviceID, input.EnvironmentID)
		if err != nil {
			return err
		}

		var updatedCount, driftedCount, staleCount int
		for _, hb := range heartbeats {
			if hb.DriftStatus == DriftStale {
				staleCount++
				continue
			}

			nextStatus, nextReasons := EvaluateDrift(expectedVV, runtime.VersionVector{
				ConfigVersion:    hb.ActiveConfigVersion,
				ResourceVersions: hb.ActiveResourceVersions,
				SecretVersions:   hb.ActiveSecretVersions,
			})
			if err := s.repo.UpdateHeartbeatDrift(ctx, hb.ID, nextStatus, nextReasons); err != nil {
				return err
			}
			if nextStatus == DriftInSync {
				updatedCount++
			} else if nextStatus == DriftDrifted {
				driftedCount++
			}
		}

		totalActive := updatedCount + driftedCount
		status := RolloutInProgress
		var completedAt *time.Time
		if totalActive > 0 && updatedCount == totalActive {
			status = RolloutCompleted
			completedAt = &now
		}

		rollout := &ServiceRollout{
			ID:                       uuid.Must(uuid.NewV7()),
			OrganizationID:           input.OrganizationID,
			ProjectID:                input.ProjectID,
			EnvironmentID:            input.EnvironmentID,
			ChangeRequestID:          input.ChangeRequestID,
			ServiceID:                serviceID,
			ExpectedConfigVersion:    expectedVV.ConfigVersion,
			ExpectedResourceVersions: expectedVV.ResourceVersions,
			ExpectedSecretVersions:   expectedVV.SecretVersions,
			TotalInstances:           totalActive,
			UpdatedInstances:         updatedCount,
			DriftedInstances:         driftedCount,
			StaleInstances:           staleCount,
			Status:                   status,
			StartedAt:                now,
			CompletedAt:              completedAt,
			UpdatedAt:                now,
		}

		if err := s.repo.CreateServiceRollout(ctx, rollout); err != nil {
			return err
		}

		if status == RolloutCompleted {
			if err := s.enqueueRolloutCompleted(ctx, rollout); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *Service) GetServiceFleetSummary(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	serviceSlug, envSlug string,
) (*FleetSummary, error) {
	if projectID == uuid.Nil {
		return nil, apperror.Validation("invalid project id", map[string]string{"projectID": "must be a valid UUID"})
	}
	if strings.TrimSpace(serviceSlug) == "" {
		return nil, apperror.Validation("service slug is required", map[string]string{"serviceSlug": "is required"})
	}
	if strings.TrimSpace(envSlug) == "" {
		return nil, apperror.Validation("env query parameter is required", map[string]string{"env": "is required"})
	}

	target, err := s.runtimeRepo.ResolveTarget(ctx, actor.OrganizationID, projectID.String(), strings.TrimSpace(serviceSlug), strings.TrimSpace(envSlug))
	if err != nil {
		return nil, err
	}

	serviceScope := access.NewServiceScope(actor.OrganizationID, target.ProjectID, target.EnvironmentID, target.ServiceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbTelemetryRead, serviceScope); err != nil {
		return nil, err
	}

	serviceName, err := s.repo.GetServiceNameByID(ctx, actor.OrganizationID, target.ServiceID)
	if err != nil {
		return nil, err
	}

	expectedVV, err := s.runtimeRepo.GetVersionVector(ctx, actor.OrganizationID, target.ProjectID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, err
	}
	latestETag := runtime.ComputeVersionVectorETag(target.ServiceID, target.EnvironmentID, expectedVV)

	instances, err := s.repo.ListActiveHeartbeats(ctx, actor.OrganizationID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, err
	}

	var inSyncCount, driftedCount, staleCount int
	for _, inst := range instances {
		switch inst.DriftStatus {
		case DriftInSync:
			inSyncCount++
		case DriftDrifted:
			driftedCount++
		case DriftStale:
			staleCount++
		}
	}

	return &FleetSummary{
		ProjectID:             target.ProjectID,
		ProjectSlug:           target.ProjectSlug,
		ServiceID:             target.ServiceID,
		ServiceSlug:           target.ServiceSlug,
		ServiceName:           serviceName,
		EnvironmentID:         target.EnvironmentID,
		EnvironmentSlug:       target.EnvironmentSlug,
		TotalInstances:        len(instances),
		InSyncCount:           inSyncCount,
		DriftedCount:          driftedCount,
		StaleCount:            staleCount,
		ExpectedVersionVector: expectedVV,
		LatestETag:            latestETag,
		Instances:             instances,
	}, nil
}

func (s *Service) GetChangeRolloutProgress(
	ctx context.Context,
	actor access.Actor,
	projectID, changeID uuid.UUID,
) ([]*ServiceRolloutView, error) {
	if projectID == uuid.Nil {
		return nil, apperror.Validation("invalid project id", map[string]string{"projectID": "must be a valid UUID"})
	}
	if changeID == uuid.Nil {
		return nil, apperror.Validation("invalid change request id", map[string]string{"changeID": "must be a valid UUID"})
	}

	meta, err := s.repo.GetChangeScopeMeta(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	scope := scopeForChangeMeta(actor.OrganizationID, projectID, meta)
	if err := s.authorizer.Require(ctx, actor, access.VerbTelemetryRead, scope); err != nil {
		return nil, err
	}

	rollouts, err := s.repo.ListRolloutsByChangeRequest(ctx, actor.OrganizationID, projectID, changeID)
	if err != nil {
		return nil, err
	}

	result := make([]*ServiceRolloutView, 0, len(rollouts))
	for i := range rollouts {
		view := rollouts[i]
		heartbeats, err := s.repo.ListActiveHeartbeats(ctx, actor.OrganizationID, view.ServiceID, view.EnvironmentID)
		if err != nil {
			return nil, err
		}
		drifted := make([]InstanceHeartbeat, 0)
		for _, hb := range heartbeats {
			if hb.DriftStatus == DriftDrifted {
				drifted = append(drifted, hb)
			}
		}
		view.DriftedInstancesList = drifted
		view.ProgressPercentage = CalculateRolloutPercentage(view.UpdatedInstances, view.TotalInstances)
		result = append(result, &view)
	}

	return result, nil
}

func (s *Service) reconcileInProgressRollout(
	ctx context.Context,
	orgID, serviceID, envID uuid.UUID,
	now time.Time,
) error {
	rollout, err := s.repo.GetInProgressRollout(ctx, orgID, serviceID, envID)
	if err != nil {
		return err
	}
	if rollout == nil {
		return nil
	}

	heartbeats, err := s.repo.ListActiveHeartbeats(ctx, orgID, serviceID, envID)
	if err != nil {
		return err
	}

	var updatedCount, driftedCount, staleCount int
	for _, hb := range heartbeats {
		switch hb.DriftStatus {
		case DriftInSync:
			updatedCount++
		case DriftDrifted:
			driftedCount++
		case DriftStale:
			staleCount++
		}
	}

	totalActive := updatedCount + driftedCount
	rollout.TotalInstances = totalActive
	rollout.UpdatedInstances = updatedCount
	rollout.DriftedInstances = driftedCount
	rollout.StaleInstances = staleCount
	rollout.UpdatedAt = now

	completedNow := false
	if totalActive > 0 && updatedCount == totalActive && driftedCount == 0 {
		rollout.Status = RolloutCompleted
		rollout.CompletedAt = &now
		completedNow = true
	}

	if err := s.repo.UpdateServiceRollout(ctx, rollout); err != nil {
		return err
	}

	if completedNow {
		return s.enqueueRolloutCompleted(ctx, rollout)
	}

	return nil
}

func (s *Service) enqueueRolloutCompleted(ctx context.Context, rollout *ServiceRollout) error {
	if s.outbox == nil {
		return nil
	}

	payload := map[string]any{
		"rollout_id":              rollout.ID.String(),
		"change_request_id":       rollout.ChangeRequestID.String(),
		"service_id":              rollout.ServiceID.String(),
		"expected_config_version": rollout.ExpectedConfigVersion,
		"total_instances":         rollout.TotalInstances,
		"updated_instances":       rollout.UpdatedInstances,
		"drifted_instances":       rollout.DriftedInstances,
		"stale_instances":         rollout.StaleInstances,
		"status":                  string(rollout.Status),
	}

	return s.outbox.Enqueue(ctx, rollout.OrganizationID, &rollout.ProjectID, &rollout.EnvironmentID, "rollout.completed", payload)
}

func (s *Service) SweepStaleInstances(ctx context.Context, now time.Time, staleAfter time.Duration) (int, error) {
	if staleAfter <= 0 {
		staleAfter = 90 * time.Second
	}
	cutoff := now.UTC().Add(-staleAfter)

	var markedCount int
	if err := s.runTx(ctx, func(txCtx context.Context) error {
		refs, err := s.repo.MarkStaleHeartbeats(txCtx, cutoff)
		if err != nil {
			return err
		}
		markedCount = len(refs)
		if markedCount == 0 {
			return nil
		}

		seen := make(map[string]struct{})
		for _, ref := range refs {
			key := ref.OrganizationID.String() + ":" + ref.ServiceID.String() + ":" + ref.EnvironmentID.String()
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			if err := s.reconcileInProgressRollout(txCtx, ref.OrganizationID, ref.ServiceID, ref.EnvironmentID, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}

	return markedCount, nil
}

func (s *Service) SweepStalledRollouts(ctx context.Context, now time.Time, stallAfter time.Duration) (int, error) {
	if stallAfter <= 0 {
		stallAfter = 10 * time.Minute
	}
	cutoff := now.UTC().Add(-stallAfter)

	candidates, err := s.repo.ListStalledRolloutCandidates(ctx, cutoff)
	if err != nil {
		return 0, err
	}

	stalledCount := 0
	for _, cand := range candidates {
		transitioned := false
		if err := s.runTx(ctx, func(txCtx context.Context) error {
			updated, err := s.repo.MarkRolloutStalled(txCtx, cand.ID, now)
			if err != nil {
				return err
			}
			if !updated {
				return nil
			}
			transitioned = true

			driftedIDs, err := s.listDriftedInstanceIDs(txCtx, cand.OrganizationID, cand.ServiceID, cand.EnvironmentID)
			if err != nil {
				return err
			}

			severity := "WARNING"
			if cand.IsProduction || strings.EqualFold(cand.EnvironmentSlug, "prod") {
				severity = "CRITICAL"
			}

			affectedInstance := ""
			if len(driftedIDs) > 0 {
				affectedInstance = driftedIDs[0]
			}

			if s.auditSvc != nil {
				if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
					OrganizationID: cand.OrganizationID,
					ActorType:      audit.ActorTypeSystem,
					Action:         "telemetry.rollout_stalled",
					TargetType:     audit.TargetTypeService,
					TargetID:       cand.ServiceID,
					EnvironmentID:  &cand.EnvironmentID,
					Metadata: redact.SanitizeMap(map[string]any{
						"rollout_id":           cand.ID.String(),
						"change_request_id":    cand.ChangeRequestID.String(),
						"service_id":           cand.ServiceID.String(),
						"service_slug":         cand.ServiceSlug,
						"environment_slug":     cand.EnvironmentSlug,
						"is_production":        cand.IsProduction,
						"severity":             severity,
						"drifted_instances":    cand.DriftedInstances,
						"updated_instances":    cand.UpdatedInstances,
						"total_instances":      cand.TotalInstances,
						"affected_instance":    affectedInstance,
						"drifted_instance_ids": driftedIDs,
					}),
				}); err != nil {
					return err
				}
			}

			if s.outbox != nil {
				payload := map[string]any{
					"rollout_id":              cand.ID.String(),
					"change_request_id":       cand.ChangeRequestID.String(),
					"service_id":              cand.ServiceID.String(),
					"service_slug":            cand.ServiceSlug,
					"service_name":            cand.ServiceName,
					"environment_id":          cand.EnvironmentID.String(),
					"environment_slug":        cand.EnvironmentSlug,
					"is_production":           cand.IsProduction,
					"severity":                severity,
					"expected_config_version": cand.ExpectedConfigVersion,
					"total_instances":         cand.TotalInstances,
					"updated_instances":       cand.UpdatedInstances,
					"drifted_instances":       cand.DriftedInstances,
					"stale_instances":         cand.StaleInstances,
					"affected_instance":       affectedInstance,
					"drifted_instance_ids":    driftedIDs,
					"impact_snapshot": map[string]any{
						"risk_level": severity,
						"affected_teams": []map[string]any{
							{
								"team_id":   cand.OwnerTeamID.String(),
								"team_name": cand.OwnerTeamName,
							},
						},
					},
				}
				if cand.RequestedBy != uuid.Nil {
					payload["requested_by"] = cand.RequestedBy.String()
				}
				if err := s.outbox.Enqueue(txCtx, cand.OrganizationID, &cand.ProjectID, &cand.EnvironmentID, "telemetry.drift_detected", payload); err != nil {
					return err
				}
			}

			return nil
		}); err != nil {
			return stalledCount, err
		}
		if transitioned {
			stalledCount++
		}
	}

	return stalledCount, nil
}

func (s *Service) PruneExpiredHeartbeats(ctx context.Context, olderThan time.Time) (int, error) {
	return s.repo.PruneHistoricalHeartbeats(ctx, olderThan)
}

func (s *Service) listDriftedInstanceIDs(ctx context.Context, orgID, serviceID, envID uuid.UUID) ([]string, error) {
	heartbeats, err := s.repo.ListActiveHeartbeats(ctx, orgID, serviceID, envID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0)
	for _, hb := range heartbeats {
		if hb.DriftStatus == DriftDrifted {
			ids = append(ids, hb.InstanceID)
		}
	}
	return ids, nil
}

func uniqueServiceIDs(input ChangeRolloutInput) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{})
	ids := make([]uuid.UUID, 0, len(input.DirectServiceIDs)+1)

	for _, id := range input.DirectServiceIDs {
		if id == uuid.Nil {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	if len(ids) == 0 && input.TargetType == "SERVICE_CONFIG" && input.TargetID != uuid.Nil {
		ids = append(ids, input.TargetID)
	}

	return ids
}

func scopeForChangeMeta(orgID, projectID uuid.UUID, meta *ChangeScopeMeta) access.Scope {
	if meta.TargetType == "SERVICE_CONFIG" && meta.TargetID != uuid.Nil {
		return access.NewServiceScope(orgID, projectID, meta.EnvironmentID, meta.TargetID)
	}
	if meta.TargetType == "RESOURCE_METADATA" && meta.TargetID != uuid.Nil {
		return access.NewResourceScope(orgID, projectID, meta.EnvironmentID, meta.TargetID)
	}
	return access.NewEnvironmentScope(orgID, projectID, meta.EnvironmentID)
}
