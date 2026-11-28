package configitem

import (
	"context"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type ServiceRepository interface {
	GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*service.Service, error)
}

type EnvironmentRepository interface {
	GetByID(ctx context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error)
}

type Service struct {
	repo       ConfigRepository
	svcRepo    ServiceRepository
	envRepo    EnvironmentRepository
	authorizer *access.Authorizer
	auditSvc   *audit.Service
	txManager  *database.TxManager
}

// NewService constructs a ConfigItem application service with explicit dependencies.
func NewService(
	repo ConfigRepository,
	svcRepo ServiceRepository,
	envRepo EnvironmentRepository,
	authorizer *access.Authorizer,
	auditSvc *audit.Service,
	txManager *database.TxManager,
) *Service {
	return &Service{
		repo:       repo,
		svcRepo:    svcRepo,
		envRepo:    envRepo,
		authorizer: authorizer,
		auditSvc:   auditSvc,
		txManager:  txManager,
	}
}

func (s *Service) ListServiceConfigs(
	ctx context.Context,
	actor access.Actor,
	projectID, serviceID, envID uuid.UUID,
) ([]*ConfigItem, error) {
	if _, err := s.svcRepo.GetByID(ctx, actor.OrganizationID, projectID, serviceID); err != nil {
		return nil, err
	}
	if _, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, envID); err != nil {
		return nil, err
	}

	scope := access.NewServiceScope(actor.OrganizationID, projectID, envID, serviceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbConfigRead, scope); err != nil {
		return nil, err
	}

	items, err := s.repo.ListByServiceAndEnv(ctx, actor.OrganizationID, projectID, serviceID, envID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []*ConfigItem{}
	}

	return items, nil
}

func (s *Service) GetKeyVersionHistory(
	ctx context.Context,
	actor access.Actor,
	projectID, configItemID uuid.UUID,
) ([]*ConfigVersion, error) {
	item, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, configItemID)
	if err != nil {
		return nil, err
	}

	scope := access.NewServiceScope(actor.OrganizationID, projectID, item.EnvironmentID, item.ServiceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbConfigRead, scope); err != nil {
		return nil, err
	}

	versions, err := s.repo.ListVersionHistory(ctx, actor.OrganizationID, configItemID)
	if err != nil {
		return nil, err
	}
	if versions == nil {
		versions = []*ConfigVersion{}
	}

	return versions, nil
}

func (s *Service) CompareVersions(
	ctx context.Context,
	actor access.Actor,
	projectID, configItemID uuid.UUID,
	oldVersion, newVersion int,
) (ConfigVersionDiff, error) {
	if oldVersion < 1 || newVersion < 1 {
		return ConfigVersionDiff{}, apperror.Validation("invalid version numbers", map[string]string{
			"version": "must be integers greater than or equal to 1",
		})
	}

	item, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, configItemID)
	if err != nil {
		return ConfigVersionDiff{}, err
	}

	scope := access.NewServiceScope(actor.OrganizationID, projectID, item.EnvironmentID, item.ServiceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbConfigRead, scope); err != nil {
		return ConfigVersionDiff{}, err
	}

	vOld, err := s.repo.GetVersion(ctx, actor.OrganizationID, configItemID, oldVersion)
	if err != nil {
		return ConfigVersionDiff{}, err
	}

	vNew, err := s.repo.GetVersion(ctx, actor.OrganizationID, configItemID, newVersion)
	if err != nil {
		return ConfigVersionDiff{}, err
	}

	return ComputeKeyHistoryDiff(vOld, vNew), nil
}

func (s *Service) CompareEnvironments(
	ctx context.Context,
	actor access.Actor,
	projectID, serviceID, baseEnvID, compareEnvID uuid.UUID,
) (*EnvironmentComparisonResult, error) {
	if _, err := s.svcRepo.GetByID(ctx, actor.OrganizationID, projectID, serviceID); err != nil {
		return nil, err
	}

	baseEnv, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, baseEnvID)
	if err != nil {
		return nil, err
	}
	compareEnv, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, compareEnvID)
	if err != nil {
		return nil, err
	}

	baseScope := access.NewServiceScope(actor.OrganizationID, projectID, baseEnvID, serviceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbConfigRead, baseScope); err != nil {
		return nil, err
	}

	compareScope := access.NewServiceScope(actor.OrganizationID, projectID, compareEnvID, serviceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbConfigRead, compareScope); err != nil {
		return nil, err
	}

	baseItems, err := s.repo.ListByServiceAndEnv(ctx, actor.OrganizationID, projectID, serviceID, baseEnvID)
	if err != nil {
		return nil, err
	}

	compareItems, err := s.repo.ListByServiceAndEnv(ctx, actor.OrganizationID, projectID, serviceID, compareEnvID)
	if err != nil {
		return nil, err
	}

	res := CompareEnvironments(baseEnv.Slug.String(), compareEnv.Slug.String(), baseItems, compareItems)
	return &res, nil
}

// ApplyBatchMutations atomically upserts config keys, appends immutable ConfigVersions, and writes an audit entry.
// When changeReqID is nil, direct mutations are only allowed in environments with required_approvals == 0 and require config.write.
func (s *Service) ApplyBatchMutations(
	ctx context.Context,
	actor access.Actor,
	projectID, serviceID, envID uuid.UUID,
	changeReqID *uuid.UUID,
	mutations []KeyMutation,
	reason string,
) ([]*ConfigItem, error) {
	if len(mutations) == 0 {
		return nil, apperror.Validation("at least one config mutation is required", map[string]string{
			"mutations": "must not be empty",
		})
	}

	if _, err := s.svcRepo.GetByID(ctx, actor.OrganizationID, projectID, serviceID); err != nil {
		return nil, err
	}
	env, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, envID)
	if err != nil {
		return nil, err
	}

	if changeReqID == nil {
		scope := access.NewServiceScope(actor.OrganizationID, projectID, envID, serviceID)
		if err := s.authorizer.Require(ctx, actor, access.VerbConfigWrite, scope); err != nil {
			return nil, err
		}
		if env.RequiredApprovals > 0 {
			return nil, apperror.Forbidden("this environment requires an approved change request before modifying configuration")
		}
	}

	trimmedReason := strings.TrimSpace(reason)
	updatedItems := make([]*ConfigItem, 0, len(mutations))
	mutatedSummaries := make([]map[string]any, 0, len(mutations))

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		for _, m := range mutations {
			item, ver, summary, err := s.applySingleMutation(txCtx, actor, projectID, serviceID, envID, changeReqID, m, trimmedReason)
			if err != nil {
				return err
			}
			if err := s.repo.UpsertItemAndAppendVersion(txCtx, item, ver); err != nil {
				return err
			}
			updatedItems = append(updatedItems, item)
			mutatedSummaries = append(mutatedSummaries, summary)
		}

		if s.auditSvc != nil {
			meta := map[string]any{
				"service_id":     serviceID.String(),
				"environment_id": envID.String(),
				"reason":         trimmedReason,
				"mutations":      mutatedSummaries,
			}
			if changeReqID != nil {
				meta["change_request_id"] = changeReqID.String()
			}

			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "config.updated",
				TargetType:     audit.TargetTypeService,
				TargetID:       serviceID,
				EnvironmentID:  &envID,
				IPAddress:      actor.ClientIP,
				Metadata:       meta,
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

	return updatedItems, nil
}

func (s *Service) applySingleMutation(
	ctx context.Context,
	actor access.Actor,
	projectID, serviceID, envID uuid.UUID,
	changeReqID *uuid.UUID,
	m KeyMutation,
	reason string,
) (*ConfigItem, *ConfigVersion, map[string]any, error) {
	key, err := NewConfigKey(m.Key)
	if err != nil {
		return nil, nil, nil, err
	}

	existing, err := s.repo.GetByKey(ctx, actor.OrganizationID, projectID, serviceID, envID, key)
	if err != nil && !apperror.HasCode(err, apperror.CodeNotFound) {
		return nil, nil, nil, err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)

	if m.Delete {
		if existing == nil {
			return nil, nil, nil, apperror.NotFound("config item")
		}
		existing.MarkDeleted()
		ver := &ConfigVersion{
			ID:              uuid.Must(uuid.NewV7()),
			OrganizationID:  actor.OrganizationID,
			ConfigItemID:    existing.ID,
			VersionNumber:   existing.CurrentVersionNumber,
			ConfigValue:     existing.CurrentValue,
			ChangeRequestID: changeReqID,
			CreatedBy:       &actor.UserID,
			Reason:          reason,
			CreatedAt:       now,
		}
		return existing, ver, map[string]any{
			"config_key": key.String(),
			"version":    existing.CurrentVersionNumber,
			"deleted":    true,
		}, nil
	}

	var item *ConfigItem
	if existing == nil {
		item, err = NewConfigItem(actor.OrganizationID, projectID, envID, serviceID, key, m.ValueType, m.Value, m.Description)
		if err != nil {
			return nil, nil, nil, err
		}
	} else {
		if err := existing.ApplyMutation(m.ValueType, m.Value, m.Description); err != nil {
			return nil, nil, nil, err
		}
		item = existing
	}

	ver := &ConfigVersion{
		ID:              uuid.Must(uuid.NewV7()),
		OrganizationID:  actor.OrganizationID,
		ConfigItemID:    item.ID,
		VersionNumber:   item.CurrentVersionNumber,
		ConfigValue:     item.CurrentValue,
		ChangeRequestID: changeReqID,
		CreatedBy:       &actor.UserID,
		Reason:          reason,
		CreatedAt:       now,
	}

	return item, ver, map[string]any{
		"config_key": key.String(),
		"version":    item.CurrentVersionNumber,
		"value_type": string(item.ValueType),
	}, nil
}

// RollbackConfigVersion restores a historical version by appending a new forward version (ADR-015).
func (s *Service) RollbackConfigVersion(
	ctx context.Context,
	actor access.Actor,
	projectID, configItemID uuid.UUID,
	targetVersion int,
	changeReqID *uuid.UUID,
	reason string,
) (*ConfigItem, error) {
	if targetVersion < 1 {
		return nil, apperror.Validation("invalid target version", map[string]string{
			"target_version": "must be greater than or equal to 1",
		})
	}

	item, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, configItemID)
	if err != nil {
		return nil, err
	}

	env, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, item.EnvironmentID)
	if err != nil {
		return nil, err
	}

	if changeReqID == nil {
		scope := access.NewServiceScope(actor.OrganizationID, projectID, item.EnvironmentID, item.ServiceID)
		if err := s.authorizer.Require(ctx, actor, access.VerbConfigWrite, scope); err != nil {
			return nil, err
		}
		if env.RequiredApprovals > 0 {
			return nil, apperror.Forbidden("this environment requires an approved change request before rolling back configuration")
		}
	}

	targetVer, err := s.repo.GetVersion(ctx, actor.OrganizationID, configItemID, targetVersion)
	if err != nil {
		return nil, err
	}

	if err := item.ApplyMutation(item.ValueType, targetVer.ConfigValue, ""); err != nil {
		return nil, err
	}

	trimmedReason := strings.TrimSpace(reason)
	ver := &ConfigVersion{
		ID:                  uuid.Must(uuid.NewV7()),
		OrganizationID:      actor.OrganizationID,
		ConfigItemID:        item.ID,
		VersionNumber:       item.CurrentVersionNumber,
		ConfigValue:         targetVer.ConfigValue,
		ChangeRequestID:     changeReqID,
		RollbackFromVersion: &targetVersion,
		CreatedBy:           &actor.UserID,
		Reason:              trimmedReason,
		CreatedAt:           time.Now().UTC().Truncate(time.Microsecond),
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.UpsertItemAndAppendVersion(txCtx, item, ver); err != nil {
			return err
		}

		if s.auditSvc != nil {
			meta := map[string]any{
				"config_item_id":        item.ID.String(),
				"config_key":            item.Key.String(),
				"new_version":           item.CurrentVersionNumber,
				"rollback_from_version": targetVersion,
				"reason":                trimmedReason,
			}
			if changeReqID != nil {
				meta["change_request_id"] = changeReqID.String()
			}

			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "config.rolled_back",
				TargetType:     audit.TargetTypeService,
				TargetID:       item.ServiceID,
				EnvironmentID:  &item.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata:       meta,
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

	return item, nil
}
