package impact

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/environment"
	"github.com/PathumSandeepa/iconfigly-api/internal/resource"
	"github.com/PathumSandeepa/iconfigly-api/internal/secretref"
	"github.com/PathumSandeepa/iconfigly-api/internal/service"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/google/uuid"
)

type ServiceRepository interface {
	GetByID(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (*service.Service, error)
}

type ResourceRepository interface {
	GetByID(ctx context.Context, orgID, projectID, resourceID uuid.UUID) (*resource.Resource, error)
}

type SecretRefRepository interface {
	GetByID(ctx context.Context, orgID, projectID, secretRefID uuid.UUID) (*secretref.SecretRef, error)
}

type EnvironmentRepository interface {
	GetByID(ctx context.Context, orgID, projectID, envID uuid.UUID) (*environment.Environment, error)
}

type TeamRepository interface {
	GetByID(ctx context.Context, orgID, teamID uuid.UUID) (*team.Team, error)
}

// Analyzer computes blast-radius impact reports across direct bindings and transitive service dependencies.
type Analyzer struct {
	repo       ImpactGraphRepository
	svcRepo    ServiceRepository
	resRepo    ResourceRepository
	secRefRepo SecretRefRepository
	envRepo    EnvironmentRepository
	teamRepo   TeamRepository
}

// NewAnalyzer constructs an Impact Analyzer with explicit repository interfaces.
func NewAnalyzer(
	repo ImpactGraphRepository,
	svcRepo ServiceRepository,
	resRepo ResourceRepository,
	secRefRepo SecretRefRepository,
	envRepo EnvironmentRepository,
	teamRepo TeamRepository,
) *Analyzer {
	return &Analyzer{
		repo:       repo,
		svcRepo:    svcRepo,
		resRepo:    resRepo,
		secRefRepo: secRefRepo,
		envRepo:    envRepo,
		teamRepo:   teamRepo,
	}
}

// ComputeImpact discovers direct and transitive upstream callers, aggregates affected teams,
// and computes the deterministic RiskScore and RiskLevel.
func (a *Analyzer) ComputeImpact(ctx context.Context, input AnalyzeInput) (*ImpactReport, error) {
	if err := validateAnalyzeInput(input); err != nil {
		return nil, err
	}

	env, err := a.envRepo.GetByID(ctx, input.OrganizationID, input.ProjectID, input.EnvironmentID)
	if err != nil {
		return nil, err
	}

	targetName, direct, err := a.resolveDirectImpact(ctx, input)
	if err != nil {
		return nil, err
	}
	direct = deduplicateDirect(direct)

	seedIDs := make([]uuid.UUID, 0, len(direct))
	directSet := make(map[uuid.UUID]struct{}, len(direct))
	for _, d := range direct {
		seedIDs = append(seedIDs, d.ServiceID)
		directSet[d.ServiceID] = struct{}{}
	}

	var transitive []AffectedServiceNode
	if len(seedIDs) > 0 {
		rawTransitive, err := a.repo.FindTransitiveDependentServices(
			ctx,
			input.OrganizationID,
			input.ProjectID,
			input.EnvironmentID,
			seedIDs,
			MaxTraversalDepth,
		)
		if err != nil {
			return nil, err
		}
		transitive = deduplicateTransitive(rawTransitive, directSet)
	} else {
		transitive = []AffectedServiceNode{}
	}

	affectedTeams := aggregateAffectedTeams(direct, transitive)
	riskScore := computeRiskScore(len(direct), len(transitive), env.IsProduction, input.TargetType)

	return &ImpactReport{
		TargetType:            input.TargetType,
		TargetID:              input.TargetID,
		TargetName:            targetName,
		EnvironmentID:         env.ID,
		EnvironmentSlug:       env.Slug.String(),
		IsProduction:          env.IsProduction,
		DirectServices:        direct,
		TransitiveServices:    transitive,
		AffectedTeams:         affectedTeams,
		TotalAffectedServices: len(direct) + len(transitive),
		RiskScore:             riskScore,
		RiskLevel:             RiskLevelFromScore(riskScore),
		ComputedAt:            time.Now().UTC().Truncate(time.Microsecond),
	}, nil
}

func validateAnalyzeInput(input AnalyzeInput) error {
	fields := make(map[string]string)
	if input.OrganizationID == uuid.Nil {
		fields["organization_id"] = "is required"
	}
	if input.ProjectID == uuid.Nil {
		fields["project_id"] = "is required"
	}
	if input.EnvironmentID == uuid.Nil {
		fields["environment_id"] = "is required"
	}
	if input.TargetID == uuid.Nil {
		fields["target_id"] = "is required"
	}
	if !IsValidTargetType(input.TargetType) {
		fields["target_type"] = "must be SERVICE_CONFIG, RESOURCE_METADATA, or SECRET_ROTATION"
	}
	if len(fields) > 0 {
		return apperror.Validation("invalid impact analysis input", fields)
	}
	return nil
}

func (a *Analyzer) resolveDirectImpact(ctx context.Context, input AnalyzeInput) (string, []AffectedServiceNode, error) {
	switch input.TargetType {
	case TargetServiceConfig:
		node, err := a.buildServiceNode(ctx, input.OrganizationID, input.ProjectID, input.TargetID)
		if err != nil {
			return "", nil, err
		}
		return node.Name, []AffectedServiceNode{node}, nil

	case TargetResourceMetadata:
		res, err := a.resRepo.GetByID(ctx, input.OrganizationID, input.ProjectID, input.TargetID)
		if err != nil {
			return "", nil, err
		}
		if res.EnvironmentID != input.EnvironmentID {
			return "", nil, apperror.Validation("resource does not belong to target environment", map[string]string{
				"environment_id": "does not match resource environment",
			})
		}
		direct, err := a.repo.FindDirectBoundServices(ctx, input.OrganizationID, input.ProjectID, input.EnvironmentID, res.ID)
		if err != nil {
			return "", nil, err
		}
		return res.Name, direct, nil

	case TargetSecretRotation:
		ref, err := a.secRefRepo.GetByID(ctx, input.OrganizationID, input.ProjectID, input.TargetID)
		if err != nil {
			return "", nil, err
		}
		if ref.EnvironmentID != input.EnvironmentID {
			return "", nil, apperror.Validation("secret reference does not belong to target environment", map[string]string{
				"environment_id": "does not match secret reference environment",
			})
		}

		targetName := ref.RefKey
		var direct []AffectedServiceNode

		if ref.ResourceID != nil && *ref.ResourceID != uuid.Nil {
			res, err := a.resRepo.GetByID(ctx, input.OrganizationID, input.ProjectID, *ref.ResourceID)
			if err != nil {
				return "", nil, err
			}
			targetName = res.Name + " (" + ref.RefKey + ")"
			bound, err := a.repo.FindDirectBoundServices(ctx, input.OrganizationID, input.ProjectID, input.EnvironmentID, res.ID)
			if err != nil {
				return "", nil, err
			}
			direct = append(direct, bound...)
		}

		if ref.ServiceID != nil && *ref.ServiceID != uuid.Nil {
			node, err := a.buildServiceNode(ctx, input.OrganizationID, input.ProjectID, *ref.ServiceID)
			if err != nil {
				return "", nil, err
			}
			if ref.ResourceID == nil {
				targetName = node.Name + " (" + ref.RefKey + ")"
			}
			direct = append(direct, node)
		}

		return targetName, direct, nil

	default:
		return "", nil, apperror.Validation("unsupported target type", map[string]string{
			"target_type": "must be SERVICE_CONFIG, RESOURCE_METADATA, or SECRET_ROTATION",
		})
	}
}

func (a *Analyzer) buildServiceNode(ctx context.Context, orgID, projectID, serviceID uuid.UUID) (AffectedServiceNode, error) {
	svc, err := a.svcRepo.GetByID(ctx, orgID, projectID, serviceID)
	if err != nil {
		return AffectedServiceNode{}, err
	}

	var teamSlug, teamName string
	if a.teamRepo != nil {
		if ownerTeam, err := a.teamRepo.GetByID(ctx, orgID, svc.OwnerTeamID); err == nil && ownerTeam != nil {
			teamSlug = ownerTeam.Slug.String()
			teamName = ownerTeam.Name
		}
	}

	return AffectedServiceNode{
		ServiceID:      svc.ID,
		Slug:           svc.Slug.String(),
		Name:           svc.Name,
		OwnerTeamID:    svc.OwnerTeamID,
		OwnerTeamSlug:  teamSlug,
		OwnerTeamName:  teamName,
		Distance:       1,
		DependencyPath: []string{svc.Slug.String()},
	}, nil
}

func deduplicateDirect(nodes []AffectedServiceNode) []AffectedServiceNode {
	if len(nodes) == 0 {
		return []AffectedServiceNode{}
	}

	seen := make(map[uuid.UUID]AffectedServiceNode, len(nodes))
	for _, n := range nodes {
		n.Distance = 1
		if len(n.DependencyPath) == 0 {
			n.DependencyPath = []string{n.Slug}
		}
		if existing, ok := seen[n.ServiceID]; !ok || (existing.AccessMode == "" && n.AccessMode != "") {
			seen[n.ServiceID] = n
		}
	}

	out := make([]AffectedServiceNode, 0, len(seen))
	for _, n := range seen {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Slug < out[j].Slug
	})
	return out
}

func deduplicateTransitive(nodes []AffectedServiceNode, directSet map[uuid.UUID]struct{}) []AffectedServiceNode {
	best := make(map[uuid.UUID]AffectedServiceNode, len(nodes))
	for _, n := range nodes {
		if _, isDirect := directSet[n.ServiceID]; isDirect {
			continue
		}
		if n.Distance < 2 || n.Distance > MaxTraversalDepth {
			continue
		}
		cur, exists := best[n.ServiceID]
		if !exists || n.Distance < cur.Distance || (n.Distance == cur.Distance && strings.Join(n.DependencyPath, ">") < strings.Join(cur.DependencyPath, ">")) {
			best[n.ServiceID] = n
		}
	}

	out := make([]AffectedServiceNode, 0, len(best))
	for _, n := range best {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Distance != out[j].Distance {
			return out[i].Distance < out[j].Distance
		}
		return out[i].Slug < out[j].Slug
	})
	return out
}

func aggregateAffectedTeams(direct, transitive []AffectedServiceNode) []AffectedTeamSummary {
	type teamAcc struct {
		summary AffectedTeamSummary
		slugSet map[string]struct{}
	}

	teams := make(map[uuid.UUID]*teamAcc)
	addNodes := func(nodes []AffectedServiceNode) {
		for _, n := range nodes {
			if n.OwnerTeamID == uuid.Nil {
				continue
			}
			acc, ok := teams[n.OwnerTeamID]
			if !ok {
				acc = &teamAcc{
					summary: AffectedTeamSummary{
						TeamID:   n.OwnerTeamID,
						TeamSlug: n.OwnerTeamSlug,
						TeamName: n.OwnerTeamName,
					},
					slugSet: make(map[string]struct{}),
				}
				teams[n.OwnerTeamID] = acc
			}
			if _, seen := acc.slugSet[n.Slug]; !seen {
				acc.slugSet[n.Slug] = struct{}{}
				acc.summary.ServiceSlugs = append(acc.summary.ServiceSlugs, n.Slug)
			}
		}
	}

	addNodes(direct)
	addNodes(transitive)

	out := make([]AffectedTeamSummary, 0, len(teams))
	for _, acc := range teams {
		sort.Strings(acc.summary.ServiceSlugs)
		out = append(out, acc.summary)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TeamSlug != out[j].TeamSlug {
			return out[i].TeamSlug < out[j].TeamSlug
		}
		return out[i].TeamName < out[j].TeamName
	})
	return out
}

func computeRiskScore(directCount, transitiveCount int, isProduction bool, targetType ChangeTargetType) int {
	score := (directCount * 15) + (transitiveCount * 5)
	if isProduction {
		score += 50
	}
	if targetType == TargetSecretRotation || targetType == TargetResourceMetadata {
		score += 15
	}
	return score
}
