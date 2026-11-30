package secretref

import (
	"context"
	"strconv"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type EnvironmentRepository interface {
	GetByID(ctx context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error)
}

type ResourceRepository interface {
	GetByID(ctx context.Context, orgID, projectID, resourceID uuid.UUID) (*resource.Resource, error)
	IncrementVersion(ctx context.Context, orgID, projectID, resourceID uuid.UUID) error
}

type ServiceRepository interface {
	GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*service.Service, error)
}

type Service struct {
	repo       SecretRefRepository
	envRepo    EnvironmentRepository
	resRepo    ResourceRepository
	svcRepo    ServiceRepository
	provider   secretprovider.SecretProvider
	authorizer *access.Authorizer
	auditSvc   *audit.Service
	txManager  *database.TxManager
}

// NewService constructs a SecretRef application service with hexagonal SecretProvider port.
func NewService(
	repo SecretRefRepository,
	envRepo EnvironmentRepository,
	resRepo ResourceRepository,
	svcRepo ServiceRepository,
	provider secretprovider.SecretProvider,
	authorizer *access.Authorizer,
	auditSvc *audit.Service,
	txManager *database.TxManager,
) *Service {
	return &Service{
		repo:       repo,
		envRepo:    envRepo,
		resRepo:    resRepo,
		svcRepo:    svcRepo,
		provider:   provider,
		authorizer: authorizer,
		auditSvc:   auditSvc,
		txManager:  txManager,
	}
}

func (s *Service) CreateSecretRef(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	cmd CreateSecretRefCmd,
) (*SecretRef, error) {
	if cmd.EnvironmentID == uuid.Nil {
		return nil, apperror.Validation("environment_id is required", map[string]string{
			"environment_id": "must be a valid UUID",
		})
	}
	if _, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, cmd.EnvironmentID); err != nil {
		return nil, err
	}

	envScope := access.NewEnvironmentScope(actor.OrganizationID, projectID, cmd.EnvironmentID)
	if err := s.authorizer.Require(ctx, actor, access.VerbCatalogWrite, envScope); err != nil {
		return nil, err
	}

	if cmd.ResourceID != nil && *cmd.ResourceID != uuid.Nil {
		res, err := s.resRepo.GetByID(ctx, actor.OrganizationID, projectID, *cmd.ResourceID)
		if err != nil {
			return nil, err
		}
		if res.EnvironmentID != cmd.EnvironmentID {
			return nil, apperror.Validation("resource does not belong to target environment", map[string]string{
				"resource_id": "must belong to the specified environment_id",
			})
		}
	}
	if cmd.ServiceID != nil && *cmd.ServiceID != uuid.Nil {
		if _, err := s.svcRepo.GetByID(ctx, actor.OrganizationID, projectID, *cmd.ServiceID); err != nil {
			return nil, err
		}
	}

	secretURI, err := NewSecretURI(cmd.SecretURI)
	if err != nil {
		return nil, err
	}
	if err := s.provider.ValidateRef(ctx, secretURI.String()); err != nil {
		return nil, err
	}

	providerType := cmd.ProviderType
	if providerType == "" {
		providerType = ProviderType(s.provider.Name())
	}

	ref, err := NewSecretRef(
		actor.OrganizationID,
		projectID,
		cmd.EnvironmentID,
		cmd.ResourceID,
		cmd.ServiceID,
		cmd.RefKey,
		providerType,
		secretURI,
		cmd.RotationIntervalDays,
		&actor.UserID,
	)
	if err != nil {
		return nil, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.Create(txCtx, ref); err != nil {
			return err
		}

		if s.auditSvc != nil {
			targetType, targetID := auditTargetForRef(ref)
			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "secret_ref.created",
				TargetType:     targetType,
				TargetID:       targetID,
				EnvironmentID:  &ref.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"secret_ref_id": ref.ID.String(),
					"ref_key":       ref.RefKey,
					"provider_type": string(ref.ProviderType),
					"secret_uri":    ref.SecretURI.String(),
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

	return ref, nil
}

func (s *Service) ListSecretRefs(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	filter ListFilter,
) ([]*SecretRef, error) {
	scope := access.NewProjectScope(actor.OrganizationID, projectID)
	if filter.EnvironmentID != nil {
		scope = access.NewEnvironmentScope(actor.OrganizationID, projectID, *filter.EnvironmentID)
	}
	if err := s.authorizer.Require(ctx, actor, access.VerbCatalogRead, scope); err != nil {
		return nil, err
	}

	refs, err := s.repo.List(ctx, actor.OrganizationID, projectID, filter)
	if err != nil {
		return nil, err
	}
	if refs == nil {
		refs = []*SecretRef{}
	}

	return refs, nil
}

// ResolveSecretRef enforces the strict secretref.resolve permission, fetches the ephemeral value
// from SecretProvider, and records an audit entry without ever persisting or logging the secret value.
func (s *Service) ResolveSecretRef(
	ctx context.Context,
	actor access.Actor,
	projectID, secretRefID uuid.UUID,
) (*ResolvedSecretDTO, error) {
	ref, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, secretRefID)
	if err != nil {
		return nil, err
	}

	targetScope := accessScopeForRef(actor.OrganizationID, projectID, ref)
	if err := s.authorizer.Require(ctx, actor, access.VerbSecretRefResolve, targetScope); err != nil {
		return nil, err
	}

	resolved, err := s.provider.ResolveSecret(ctx, ref.SecretURI.String(), ref.VersionHint)
	if err != nil {
		return nil, err
	}

	if s.auditSvc != nil {
		err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
			targetType, targetID := auditTargetForRef(ref)
			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "secret_ref.resolved",
				TargetType:     targetType,
				TargetID:       targetID,
				EnvironmentID:  &ref.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"secret_ref_id":    ref.ID.String(),
					"ref_key":          ref.RefKey,
					"provider_type":    string(ref.ProviderType),
					"resolved_version": resolved.Version,
				},
			})
			return err
		})
		if err != nil {
			return nil, err
		}
	}

	return &ResolvedSecretDTO{
		SecretRefID:     ref.ID,
		RefKey:          ref.RefKey,
		ProviderType:    ref.ProviderType,
		SecretURI:       ref.SecretURI.String(),
		Value:           resolved.Value.Expose(),
		Version:         resolved.Version,
		LeaseTTLSeconds: resolved.LeaseTTLSeconds,
	}, nil
}

// ExecuteRotation rotates the secret in SecretProvider, increments version_hint and last_rotated_at,
// increments resources.version if attached to a resource, and records secret_ref.rotated in audit_logs.
func (s *Service) ExecuteRotation(
	ctx context.Context,
	actor access.Actor,
	projectID, secretRefID uuid.UUID,
	changeReqID *uuid.UUID,
) (*SecretRef, error) {
	ref, err := s.repo.GetByID(ctx, actor.OrganizationID, projectID, secretRefID)
	if err != nil {
		return nil, err
	}

	env, err := s.envRepo.GetByID(ctx, actor.OrganizationID, projectID, ref.EnvironmentID)
	if err != nil {
		return nil, err
	}

	if changeReqID == nil {
		targetScope := accessScopeForRef(actor.OrganizationID, projectID, ref)
		if err := s.authorizer.Require(ctx, actor, access.VerbCatalogWrite, targetScope); err != nil {
			return nil, err
		}
		if env.RequiredApprovals > 0 {
			return nil, apperror.Forbidden("this environment requires an approved change request to rotate secret references")
		}
	}

	newVersion, err := s.provider.RotateSecret(ctx, ref.SecretURI.String(), map[string]string{
		"current_version": strconv.Itoa(ref.VersionHint),
	})
	if err != nil {
		return nil, err
	}

	rotatedAt := time.Now().UTC().Truncate(time.Microsecond)
	var updated *SecretRef

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		updated, err = s.repo.UpdateRotation(txCtx, actor.OrganizationID, ref.ID, newVersion, rotatedAt)
		if err != nil {
			return err
		}

		if ref.ResourceID != nil && *ref.ResourceID != uuid.Nil {
			if err := s.resRepo.IncrementVersion(txCtx, actor.OrganizationID, projectID, *ref.ResourceID); err != nil {
				return err
			}
		}

		if s.auditSvc != nil {
			targetType, targetID := auditTargetForRef(ref)
			meta := map[string]any{
				"secret_ref_id":    ref.ID.String(),
				"ref_key":          ref.RefKey,
				"previous_version": ref.VersionHint,
				"new_version":      newVersion,
			}
			if changeReqID != nil {
				meta["change_request_id"] = changeReqID.String()
			}

			_, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				Action:         "secret_ref.rotated",
				TargetType:     targetType,
				TargetID:       targetID,
				EnvironmentID:  &ref.EnvironmentID,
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

	return updated, nil
}

func accessScopeForRef(orgID, projectID uuid.UUID, ref *SecretRef) access.Scope {
	if ref.ResourceID != nil && *ref.ResourceID != uuid.Nil {
		return access.NewResourceScope(orgID, projectID, ref.EnvironmentID, *ref.ResourceID)
	}
	if ref.ServiceID != nil && *ref.ServiceID != uuid.Nil {
		return access.NewServiceScope(orgID, projectID, ref.EnvironmentID, *ref.ServiceID)
	}
	return access.NewEnvironmentScope(orgID, projectID, ref.EnvironmentID)
}

func auditTargetForRef(ref *SecretRef) (string, uuid.UUID) {
	if ref.ResourceID != nil && *ref.ResourceID != uuid.Nil {
		return audit.TargetTypeResource, *ref.ResourceID
	}
	if ref.ServiceID != nil && *ref.ServiceID != uuid.Nil {
		return audit.TargetTypeService, *ref.ServiceID
	}
	return audit.TargetTypeEnvironment, ref.EnvironmentID
}
