package runtime

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretprovider"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
	"github.com/google/uuid"
)

type Authorizer interface {
	Require(ctx context.Context, actor access.Actor, verb access.PermissionVerb, targetScope access.Scope) error
}

type AuditRecorder interface {
	Record(ctx context.Context, cmd audit.RecordCmd) (*audit.AuditEntry, error)
}

type providerRouter interface {
	ForType(providerType string) (secretprovider.SecretProvider, error)
}

type Service struct {
	repo       RuntimeRepository
	authorizer Authorizer
	provider   secretprovider.SecretProvider
	auditSvc   AuditRecorder
}

func NewService(
	repo RuntimeRepository,
	authorizer Authorizer,
	provider secretprovider.SecretProvider,
	auditSvc AuditRecorder,
) *Service {
	return &Service{
		repo:       repo,
		authorizer: authorizer,
		provider:   provider,
		auditSvc:   auditSvc,
	}
}

func (s *Service) AssembleBundle(
	ctx context.Context,
	actor access.Actor,
	query BundleQuery,
) (*RuntimeBundle, bool, error) {
	if err := validateBundleQuery(query); err != nil {
		return nil, false, err
	}

	target, err := s.repo.ResolveTarget(
		ctx,
		actor.OrganizationID,
		strings.TrimSpace(query.Project),
		strings.TrimSpace(query.Service),
		strings.TrimSpace(query.Environment),
	)
	if err != nil {
		return nil, false, err
	}

	serviceScope := access.NewServiceScope(actor.OrganizationID, target.ProjectID, target.EnvironmentID, target.ServiceID)
	if err := s.authorizer.Require(ctx, actor, access.VerbConfigRead, serviceScope); err != nil {
		return nil, false, err
	}

	vv, err := s.repo.GetVersionVector(ctx, actor.OrganizationID, target.ProjectID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, false, err
	}

	expectedETag := ComputeVersionVectorETag(target.ServiceID, target.EnvironmentID, vv)
	if query.IfNoneMatch != "" && ETagMatches(query.IfNoneMatch, expectedETag) {
		return nil, true, nil
	}

	configs, err := s.repo.ListActiveConfigs(ctx, actor.OrganizationID, target.ProjectID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, false, err
	}
	if configs == nil {
		configs = make(map[string]string)
	}

	boundResources, err := s.repo.ListBoundResources(ctx, actor.OrganizationID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, false, err
	}

	resourcesMap := make(map[string]map[string]any, len(boundResources))
	flatEnv := make(map[string]redact.SecretString)

	for _, res := range boundResources {
		metaCopy := make(map[string]any, len(res.ConnectionMetadata))
		for metaKey, metaVal := range res.ConnectionMetadata {
			metaCopy[metaKey] = metaVal
			formatted, ok := FormatMetadataValue(metaVal)
			if !ok {
				continue
			}
			envKey := NormalizeEnvKey(res.Slug, metaKey)
			if envKey == "" {
				continue
			}
			flatEnv[envKey] = redact.NewSecretString(formatted)
		}
		resourcesMap[res.Slug] = metaCopy
	}

	for key, val := range configs {
		flatEnv[key] = redact.NewSecretString(val)
	}

	secretsMap := make(map[string]redact.SecretString)
	if query.ResolveSecrets {
		resolvedKeys, err := s.resolveAttachedSecrets(ctx, actor, target, serviceScope, secretsMap, flatEnv)
		if err != nil {
			return nil, false, err
		}
		if err := s.recordBundleResolvedAudit(ctx, actor, target, expectedETag, vv.ConfigVersion, resolvedKeys); err != nil {
			return nil, false, err
		}
	}

	bundle := &RuntimeBundle{
		ServiceID:       target.ServiceID,
		EnvironmentID:   target.EnvironmentID,
		ProjectSlug:     target.ProjectSlug,
		ServiceSlug:     target.ServiceSlug,
		EnvironmentSlug: target.EnvironmentSlug,
		ETag:            expectedETag,
		VersionVector:   vv,
		Configs:         configs,
		Resources:       resourcesMap,
		Secrets:         secretsMap,
		FlatEnv:         flatEnv,
		GeneratedAt:     time.Now().UTC().Truncate(time.Microsecond),
	}

	return bundle, false, nil
}

func (s *Service) resolveAttachedSecrets(
	ctx context.Context,
	actor access.Actor,
	target *ResolvedTarget,
	serviceScope access.Scope,
	secretsMap map[string]redact.SecretString,
	flatEnv map[string]redact.SecretString,
) ([]string, error) {
	refs, err := s.repo.ListAttachedSecretRefs(ctx, actor.OrganizationID, target.ProjectID, target.ServiceID, target.EnvironmentID)
	if err != nil {
		return nil, err
	}

	if len(refs) == 0 {
		if err := s.authorizer.Require(ctx, actor, access.VerbSecretRefResolve, serviceScope); err != nil {
			return nil, err
		}
		return []string{}, nil
	}

	resolvedKeys := make([]string, 0, len(refs))
	for _, ref := range refs {
		refScope := scopeForAttachedRef(actor.OrganizationID, target, ref)
		if err := s.authorizer.Require(ctx, actor, access.VerbSecretRefResolve, refScope); err != nil {
			return nil, err
		}

		if ref.EngineType != "" && ref.EngineType != secretprovider.EngineTypeKVV2 {
			continue
		}

		prov, err := s.providerFor(ref.ProviderType)
		if err != nil {
			return nil, err
		}

		resolved, err := prov.ResolveSecret(ctx, ref.SecretURI, ref.VersionHint)
		if err != nil {
			return nil, err
		}

		secretsMap[ref.RefKey] = resolved.Value
		flatEnv[ref.RefKey] = resolved.Value
		resolvedKeys = append(resolvedKeys, ref.RefKey)
	}

	slices.Sort(resolvedKeys)
	return resolvedKeys, nil
}

func (s *Service) providerFor(providerType string) (secretprovider.SecretProvider, error) {
	if s.provider == nil {
		return nil, apperror.Internal(nil)
	}
	if router, ok := s.provider.(providerRouter); ok {
		return router.ForType(providerType)
	}
	return s.provider, nil
}

func (s *Service) recordBundleResolvedAudit(
	ctx context.Context,
	actor access.Actor,
	target *ResolvedTarget,
	etag string,
	configVersion int,
	resolvedKeys []string,
) error {
	if s.auditSvc == nil {
		return nil
	}

	_, err := s.auditSvc.Record(ctx, audit.RecordCmd{
		OrganizationID: actor.OrganizationID,
		ActorUserID:    &actor.UserID,
		Action:         "runtime.bundle_resolved",
		TargetType:     audit.TargetTypeService,
		TargetID:       target.ServiceID,
		EnvironmentID:  &target.EnvironmentID,
		IPAddress:      actor.ClientIP,
		Metadata: redact.SanitizeMap(map[string]any{
			"project_slug":         target.ProjectSlug,
			"service_slug":         target.ServiceSlug,
			"environment_slug":     target.EnvironmentSlug,
			"etag":                 etag,
			"config_version":       configVersion,
			"resolved_secret_keys": resolvedKeys,
			"resolved_count":       len(resolvedKeys),
		}),
	})
	return err
}

func scopeForAttachedRef(orgID uuid.UUID, target *ResolvedTarget, ref AttachedSecretRef) access.Scope {
	if ref.ResourceID != nil && *ref.ResourceID != uuid.Nil {
		return access.NewResourceScope(orgID, target.ProjectID, target.EnvironmentID, *ref.ResourceID)
	}
	if ref.ServiceID != nil && *ref.ServiceID != uuid.Nil {
		return access.NewServiceScope(orgID, target.ProjectID, target.EnvironmentID, *ref.ServiceID)
	}
	return access.NewEnvironmentScope(orgID, target.ProjectID, target.EnvironmentID)
}

func validateBundleQuery(query BundleQuery) error {
	fields := make(map[string]string)
	if strings.TrimSpace(query.Project) == "" {
		fields["project"] = "is required"
	}
	if strings.TrimSpace(query.Service) == "" {
		fields["service"] = "is required"
	}
	if strings.TrimSpace(query.Environment) == "" {
		fields["env"] = "is required"
	}
	if len(fields) > 0 {
		return apperror.Validation("missing runtime bundle query parameters", fields)
	}
	return nil
}
