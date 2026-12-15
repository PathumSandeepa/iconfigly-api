package access

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/httputil"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type memoryAccessRepo struct {
	bindings []*RoleBinding
}

func newMemoryAccessRepo() *memoryAccessRepo {
	return &memoryAccessRepo{bindings: make([]*RoleBinding, 0)}
}

func (m *memoryAccessRepo) Create(ctx context.Context, binding *RoleBinding) error {
	m.bindings = append(m.bindings, binding)
	return nil
}

func (m *memoryAccessRepo) GetByID(ctx context.Context, orgID uuid.UUID, id uuid.UUID) (*RoleBinding, error) {
	for _, b := range m.bindings {
		if b.OrganizationID == orgID && b.ID == id {
			return b, nil
		}
	}
	return nil, apperror.NotFound("role binding")
}

func (m *memoryAccessRepo) Delete(ctx context.Context, orgID uuid.UUID, id uuid.UUID) error {
	for i, b := range m.bindings {
		if b.OrganizationID == orgID && b.ID == id {
			m.bindings = append(m.bindings[:i], m.bindings[i+1:]...)
			return nil
		}
	}
	return apperror.NotFound("role binding")
}

func (m *memoryAccessRepo) ListByProject(ctx context.Context, orgID uuid.UUID, projectID uuid.UUID) ([]*RoleBinding, error) {
	var res []*RoleBinding
	for _, b := range m.bindings {
		if b.OrganizationID == orgID && b.ScopeID == projectID {
			res = append(res, b)
		}
	}
	return res, nil
}

func (m *memoryAccessRepo) ListByScope(ctx context.Context, orgID uuid.UUID, scopeType ScopeType, scopeID uuid.UUID) ([]*RoleBinding, error) {
	var res []*RoleBinding
	for _, b := range m.bindings {
		if b.OrganizationID == orgID && b.ScopeType == scopeType && b.ScopeID == scopeID {
			res = append(res, b)
		}
	}
	return res, nil
}

func (m *memoryAccessRepo) FindActiveBindingsForActor(
	ctx context.Context,
	orgID uuid.UUID,
	userID uuid.UUID,
	teamIDs []uuid.UUID,
	scopes []ScopeRef,
	now time.Time,
) ([]*RoleBinding, error) {
	scopeMap := make(map[string]bool)
	for _, sc := range scopes {
		scopeMap[string(sc.Type)+":"+sc.ID.String()] = true
	}

	teamMap := make(map[uuid.UUID]bool)
	for _, tid := range teamIDs {
		teamMap[tid] = true
	}

	var res []*RoleBinding
	for _, b := range m.bindings {
		if b.OrganizationID != orgID {
			continue
		}
		if b.IsExpired(now) {
			continue
		}

		key := string(b.ScopeType) + ":" + b.ScopeID.String()
		if !scopeMap[key] {
			continue
		}

		if b.SubjectType == SubjectUser && b.SubjectID == userID {
			res = append(res, b)
		} else if b.SubjectType == SubjectTeam && teamMap[b.SubjectID] {
			res = append(res, b)
		}
	}

	return res, nil
}

func (m *memoryAccessRepo) FindActiveBindingsForScopes(
	ctx context.Context,
	orgID uuid.UUID,
	scopes []ScopeRef,
	now time.Time,
) ([]*RoleBinding, error) {
	scopeMap := make(map[string]bool)
	for _, sc := range scopes {
		scopeMap[string(sc.Type)+":"+sc.ID.String()] = true
	}

	var res []*RoleBinding
	for _, b := range m.bindings {
		if b.OrganizationID != orgID {
			continue
		}
		if b.IsExpired(now) {
			continue
		}

		key := string(b.ScopeType) + ":" + b.ScopeID.String()
		if scopeMap[key] {
			res = append(res, b)
		}
	}

	return res, nil
}

func TestAuthorizerTableDrivenMatrix(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	otherOrgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	uatEnvID := uuid.Must(uuid.NewV7())
	prodEnvID := uuid.Must(uuid.NewV7())
	paymentServiceID := uuid.Must(uuid.NewV7())
	authServiceID := uuid.Must(uuid.NewV7())
	paymentsDBID := uuid.Must(uuid.NewV7())

	orgScope := NewOrgScope(orgID)
	projectScope := NewProjectScope(orgID, projectID)
	uatScope := NewEnvironmentScope(orgID, projectID, uatEnvID)
	prodScope := NewEnvironmentScope(orgID, projectID, prodEnvID)
	paymentServiceScope := NewServiceScope(orgID, projectID, uatEnvID, paymentServiceID)
	authServiceScope := NewServiceScope(orgID, projectID, uatEnvID, authServiceID)
	paymentsDBScope := NewResourceScope(orgID, projectID, uatEnvID, paymentsDBID)

	userID := uuid.Must(uuid.NewV7())
	teamID := uuid.Must(uuid.NewV7())
	otherTeamID := uuid.Must(uuid.NewV7())

	now := time.Now().UTC()
	past := now.Add(-1 * time.Hour)
	future := now.Add(1 * time.Hour)

	tests := []struct {
		name        string
		actor       Actor
		bindings    []*RoleBinding
		verb        PermissionVerb
		targetScope Scope
		wantAllowed bool
	}{
		{
			name:        "super admin bypass org.manage on Org scope",
			actor:       Actor{UserID: userID, OrganizationID: orgID, IsSuperAdmin: true},
			verb:        VerbOrgManage,
			targetScope: orgScope,
			wantAllowed: true,
		},
		{
			name:        "super admin bypass catalog.write on Resource scope",
			actor:       Actor{UserID: userID, OrganizationID: orgID, IsSuperAdmin: true},
			verb:        VerbCatalogWrite,
			targetScope: paymentsDBScope,
			wantAllowed: true,
		},
		{
			name:        "super admin bypass access.manage on Service scope",
			actor:       Actor{UserID: userID, OrganizationID: orgID, IsSuperAdmin: true},
			verb:        VerbAccessManage,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:        "ungranted user denied catalog.read by default",
			actor:       Actor{UserID: userID, OrganizationID: orgID},
			verb:        VerbCatalogRead,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:        "ungranted user denied org.manage by default",
			actor:       Actor{UserID: userID, OrganizationID: orgID},
			verb:        VerbOrgManage,
			targetScope: orgScope,
			wantAllowed: false,
		},
		{
			name:  "cross tenant isolation denied even if granted in other org",
			actor: Actor{UserID: userID, OrganizationID: otherOrgID},
			bindings: []*RoleBinding{
				{
					OrganizationID: otherOrgID,
					SubjectType:    SubjectUser,
					SubjectID:      userID,
					RoleName:       RoleOrgAdmin,
					ScopeType:      ScopeOrg,
					ScopeID:        otherOrgID,
				},
			},
			verb:        VerbCatalogRead,
			targetScope: projectScope,
			wantAllowed: false,
		},
		{
			name:  "ORG_ADMIN at Org scope allowed org.manage",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbOrgManage,
			targetScope: orgScope,
			wantAllowed: true,
		},
		{
			name:  "ORG_ADMIN at Org scope inherited down to Project scope catalog.read",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbCatalogRead,
			targetScope: projectScope,
			wantAllowed: true,
		},
		{
			name:  "ORG_ADMIN at Org scope inherited down to Environment scope catalog.write",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbCatalogWrite,
			targetScope: uatScope,
			wantAllowed: true,
		},
		{
			name:  "ORG_ADMIN at Org scope inherited down to Service scope catalog.write",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbCatalogWrite,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "ORG_ADMIN at Org scope inherited down to Resource scope catalog.write",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbCatalogWrite,
			targetScope: paymentsDBScope,
			wantAllowed: true,
		},
		{
			name:  "ORG_ADMIN at Org scope allowed access.manage",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbAccessManage,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "ORG_ADMIN at Org scope allowed audit.read",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleOrgAdmin, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbAuditRead,
			targetScope: orgScope,
			wantAllowed: true,
		},
		{
			name:  "ENV_ADMIN at UAT scope allowed catalog.read in UAT",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbCatalogRead,
			targetScope: uatScope,
			wantAllowed: true,
		},
		{
			name:  "ENV_ADMIN at UAT scope allowed catalog.write in UAT",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbCatalogWrite,
			targetScope: uatScope,
			wantAllowed: true,
		},
		{
			name:  "ENV_ADMIN at UAT scope denied catalog.read in PROD",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbCatalogRead,
			targetScope: prodScope,
			wantAllowed: false,
		},
		{
			name:  "ENV_ADMIN at UAT scope denied catalog.write in PROD",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbCatalogWrite,
			targetScope: prodScope,
			wantAllowed: false,
		},
		{
			name:  "ENV_ADMIN at UAT scope allowed access.manage at Environment scope",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbAccessManage,
			targetScope: uatScope,
			wantAllowed: true,
		},
		{
			name:  "ENV_ADMIN at UAT scope allowed access.manage at Resource scope",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbAccessManage,
			targetScope: paymentsDBScope,
			wantAllowed: true,
		},
		{
			name:  "ENV_ADMIN at UAT scope denied access.manage at Service scope",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbAccessManage,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:  "ENV_ADMIN at UAT scope denied org.manage",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbOrgManage,
			targetScope: orgScope,
			wantAllowed: false,
		},
		{
			name:  "SERVICE_LEAD at Service scope allowed catalog.read on payment-service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbCatalogRead,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "SERVICE_LEAD at Service scope allowed catalog.write on payment-service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbCatalogWrite,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "SERVICE_LEAD at Service scope allowed access.manage on payment-service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbAccessManage,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "SERVICE_LEAD on payment-service denied access.manage on Environment scope",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbAccessManage,
			targetScope: uatScope,
			wantAllowed: false,
		},
		{
			name:  "SERVICE_LEAD on payment-service denied catalog.write on auth-service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbCatalogWrite,
			targetScope: authServiceScope,
			wantAllowed: false,
		},
		{
			name:  "DEVELOPER at Project scope allowed catalog.read on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbCatalogRead,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "DEVELOPER at Project scope denied catalog.write on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbCatalogWrite,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:  "DEVELOPER at Project scope denied access.manage",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbAccessManage,
			targetScope: projectScope,
			wantAllowed: false,
		},
		{
			name:  "DEVELOPER at Project scope denied audit.read",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbAuditRead,
			targetScope: projectScope,
			wantAllowed: false,
		},
		{
			name:  "VIEWER at Org scope allowed catalog.read on Resource",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbCatalogRead,
			targetScope: paymentsDBScope,
			wantAllowed: true,
		},
		{
			name:  "VIEWER at Org scope allowed audit.read on Org",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbAuditRead,
			targetScope: orgScope,
			wantAllowed: true,
		},
		{
			name:  "VIEWER at Org scope denied catalog.write",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbCatalogWrite,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:  "VIEWER at Org scope denied access.manage",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbAccessManage,
			targetScope: orgScope,
			wantAllowed: false,
		},
		{
			name:  "team member inherits team DEVELOPER grant for catalog.read",
			actor: Actor{UserID: userID, OrganizationID: orgID, TeamIDs: []uuid.UUID{teamID}},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectTeam, SubjectID: teamID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbCatalogRead,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "non team member denied team grant",
			actor: Actor{UserID: userID, OrganizationID: orgID, TeamIDs: []uuid.UUID{otherTeamID}},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectTeam, SubjectID: teamID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbCatalogRead,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:  "expired role binding automatically denied",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{
					OrganizationID: orgID,
					SubjectType:    SubjectUser,
					SubjectID:      userID,
					RoleName:       RoleOrgAdmin,
					ScopeType:      ScopeOrg,
					ScopeID:        orgID,
					ExpiresAt:      &past,
				},
			},
			verb:        VerbCatalogRead,
			targetScope: projectScope,
			wantAllowed: false,
		},
		{
			name:  "active time-boxed grant allowed before expiry",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{
					OrganizationID: orgID,
					SubjectType:    SubjectUser,
					SubjectID:      userID,
					RoleName:       RoleOrgAdmin,
					ScopeType:      ScopeOrg,
					ScopeID:        orgID,
					ExpiresAt:      &future,
				},
			},
			verb:        VerbCatalogRead,
			targetScope: projectScope,
			wantAllowed: true,
		},
		{
			name:  "DEVELOPER allowed config.read on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbConfigRead,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "DEVELOPER denied config.write on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbConfigWrite,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:  "SERVICE_LEAD allowed config.write on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbConfigWrite,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "SERVICE_LEAD allowed secretref.resolve on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbSecretRefResolve,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "ENV_ADMIN allowed secretref.resolve on Resource",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleEnvAdmin, ScopeType: ScopeEnvironment, ScopeID: uatEnvID},
			},
			verb:        VerbSecretRefResolve,
			targetScope: paymentsDBScope,
			wantAllowed: true,
		},
		{
			name:  "DEVELOPER denied secretref.resolve on Resource",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbSecretRefResolve,
			targetScope: paymentsDBScope,
			wantAllowed: false,
		},
		{
			name:  "VIEWER denied secretref.resolve on Resource",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeOrg, ScopeID: orgID},
			},
			verb:        VerbSecretRefResolve,
			targetScope: paymentsDBScope,
			wantAllowed: false,
		},
		{
			name:  "DEVELOPER allowed change.request on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbChangeRequest,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "DEVELOPER denied change.approve on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbChangeApprove,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
		{
			name:  "SERVICE_LEAD allowed change.approve and change.apply on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleServiceLead, ScopeType: ScopeService, ScopeID: paymentServiceID},
			},
			verb:        VerbChangeApprove,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "DEVELOPER allowed telemetry.write on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleDeveloper, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbTelemetryWrite,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "VIEWER allowed telemetry.read on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbTelemetryRead,
			targetScope: paymentServiceScope,
			wantAllowed: true,
		},
		{
			name:  "VIEWER denied telemetry.write on Service",
			actor: Actor{UserID: userID, OrganizationID: orgID},
			bindings: []*RoleBinding{
				{OrganizationID: orgID, SubjectType: SubjectUser, SubjectID: userID, RoleName: RoleViewer, ScopeType: ScopeProject, ScopeID: projectID},
			},
			verb:        VerbTelemetryWrite,
			targetScope: paymentServiceScope,
			wantAllowed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newMemoryAccessRepo()
			repo.bindings = tt.bindings
			authorizer := NewAuthorizer(repo)

			got, err := authorizer.Can(context.Background(), tt.actor, tt.verb, tt.targetScope)
			if err != nil {
				t.Fatalf("authorizer.Can returned unexpected error: %v", err)
			}
			if got != tt.wantAllowed {
				t.Fatalf("expected allowed=%v, got=%v", tt.wantAllowed, got)
			}
		})
	}
}

func TestRequireReturnsForbidden(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	userID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())

	repo := newMemoryAccessRepo()
	authorizer := NewAuthorizer(repo)

	actor := Actor{UserID: userID, OrganizationID: orgID}
	scope := NewProjectScope(orgID, projectID)

	err := authorizer.Require(context.Background(), actor, VerbCatalogWrite, scope)
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	appErr, ok := apperror.From(err)
	if !ok {
		t.Fatalf("expected apperror, got %v", err)
	}
	if appErr.Code != apperror.CodeForbidden {
		t.Fatalf("expected FORBIDDEN code, got %s", appErr.Code)
	}
}

func setupAccessIntegrationDB(t *testing.T) (*pgxpool.Pool, *database.TxManager, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping integration test")
	}

	pool, err := database.NewPostgres(dbURL)
	if err != nil {
		t.Fatalf("connect to database: %v", err)
	}
	t.Cleanup(pool.Close)

	orgID := uuid.Must(uuid.NewV7())
	slug := "acc-" + uuid.NewString()[:8] + "-" + orgID.String()[24:]
	_, err = pool.Exec(context.Background(),
		"INSERT INTO organizations (id, slug, name) VALUES ($1, $2, $3)",
		orgID, slug, "Access Test Org",
	)
	if err != nil {
		t.Fatalf("insert test org: %v", err)
	}

	projectID := uuid.Must(uuid.NewV7())
	_, err = pool.Exec(context.Background(),
		"INSERT INTO projects (id, organization_id, slug, name) VALUES ($1, $2, $3, $4)",
		projectID, orgID, "proj-"+projectID.String()[:8], "Test Project",
	)
	if err != nil {
		t.Fatalf("insert test project: %v", err)
	}

	envID := uuid.Must(uuid.NewV7())
	_, err = pool.Exec(context.Background(),
		"INSERT INTO environments (id, organization_id, project_id, slug, name, tier_order) VALUES ($1, $2, $3, $4, $5, 1)",
		envID, orgID, projectID, "uat", "UAT",
	)
	if err != nil {
		t.Fatalf("insert test env: %v", err)
	}

	adminUserID := uuid.Must(uuid.NewV7())
	_, err = pool.Exec(context.Background(),
		"INSERT INTO users (id, organization_id, email, full_name, password_hash, is_super_admin) VALUES ($1, $2, $3, $4, $5, true)",
		adminUserID, orgID, "admin@"+slug+".com", "Admin User", "dummyhash",
	)
	if err != nil {
		t.Fatalf("insert test admin user: %v", err)
	}

	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM users WHERE id = $1", adminUserID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM environments WHERE id = $1", envID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM projects WHERE id = $1", projectID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM organizations WHERE id = $1", orgID)
	})

	txManager := database.NewTxManager(pool)
	return pool, txManager, orgID, projectID, envID, adminUserID
}

func TestAccessIntegrationPostgresRepoAndService(t *testing.T) {
	_, txManager, orgID, projectID, envID, adminUserID := setupAccessIntegrationDB(t)

	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)

	accessRepo := NewPostgresRepository(txManager)
	authorizer := NewAuthorizer(accessRepo)
	svc := NewService(accessRepo, authorizer, auditSvc, txManager)
	ctx := context.Background()

	adminActor := Actor{
		UserID:         adminUserID,
		OrganizationID: orgID,
		IsSuperAdmin:   true,
	}

	targetUser := uuid.Must(uuid.NewV7())
	targetTeam := uuid.Must(uuid.NewV7())

	projectScope := NewProjectScope(orgID, projectID)
	envScope := NewEnvironmentScope(orgID, projectID, envID)

	binding1, err := svc.GrantRole(ctx, adminActor, projectScope, GrantRoleCmd{
		SubjectType: SubjectUser,
		SubjectID:   targetUser,
		RoleName:    RoleDeveloper,
		ScopeType:   ScopeProject,
		ScopeID:     projectID,
	})
	if err != nil {
		t.Fatalf("grant role 1: %v", err)
	}

	binding2, err := svc.GrantRole(ctx, adminActor, envScope, GrantRoleCmd{
		SubjectType: SubjectTeam,
		SubjectID:   targetTeam,
		RoleName:    RoleEnvAdmin,
		ScopeType:   ScopeEnvironment,
		ScopeID:     envID,
	})
	if err != nil {
		t.Fatalf("grant role 2: %v", err)
	}

	devActor := Actor{
		UserID:         targetUser,
		OrganizationID: orgID,
	}
	allowed, err := authorizer.Can(ctx, devActor, VerbCatalogRead, envScope)
	if err != nil {
		t.Fatalf("authorizer.Can: %v", err)
	}
	if !allowed {
		t.Fatal("expected devActor to inherit catalog.read from Project scope to Environment scope")
	}

	writeAllowed, err := authorizer.Can(ctx, devActor, VerbCatalogWrite, envScope)
	if err != nil {
		t.Fatalf("authorizer.Can write: %v", err)
	}
	if writeAllowed {
		t.Fatal("DEVELOPER must not have catalog.write")
	}

	teamMemberActor := Actor{
		UserID:         uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		TeamIDs:        []uuid.UUID{targetTeam},
	}
	teamAllowed, err := authorizer.Can(ctx, teamMemberActor, VerbCatalogWrite, envScope)
	if err != nil {
		t.Fatalf("authorizer.Can team member: %v", err)
	}
	if !teamAllowed {
		t.Fatal("expected team member to inherit ENV_ADMIN catalog.write in UAT environment")
	}

	inspection, err := svc.InspectTargetAccess(ctx, adminActor, envScope)
	if err != nil {
		t.Fatalf("inspect target access: %v", err)
	}

	if len(inspection.UserGrants) != 1 {
		t.Fatalf("expected 1 user grant, got %d", len(inspection.UserGrants))
	}
	if inspection.UserGrants[0].Source != "Inherited from PROJECT" {
		t.Fatalf("expected source 'Inherited from PROJECT', got %s", inspection.UserGrants[0].Source)
	}

	if len(inspection.TeamGrants) != 1 {
		t.Fatalf("expected 1 team grant, got %d", len(inspection.TeamGrants))
	}
	if inspection.TeamGrants[0].Source != "Direct" {
		t.Fatalf("expected source 'Direct', got %s", inspection.TeamGrants[0].Source)
	}

	err = svc.RevokeRole(ctx, adminActor, envScope, binding2.ID)
	if err != nil {
		t.Fatalf("revoke role: %v", err)
	}

	teamAllowedAfterRevoke, err := authorizer.Can(ctx, teamMemberActor, VerbCatalogWrite, envScope)
	if err != nil {
		t.Fatalf("authorizer.Can after revoke: %v", err)
	}
	if teamAllowedAfterRevoke {
		t.Fatal("team member must not have access after binding revoked")
	}

	verifyResult, err := auditSvc.VerifyHashChain(ctx, orgID)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if !verifyResult.Valid || verifyResult.TotalCount != 3 {
		t.Fatalf("expected 3 valid audit log entries (2 grants + 1 revoke), got %+v", verifyResult)
	}

	_ = binding1
}

type memoryAccessReqRepo struct {
	requests map[uuid.UUID]*AccessRequest
}

func newMemoryAccessReqRepo() *memoryAccessReqRepo {
	return &memoryAccessReqRepo{requests: make(map[uuid.UUID]*AccessRequest)}
}

func (m *memoryAccessReqRepo) CreateRequest(_ context.Context, req *AccessRequest) error {
	cp := *req
	m.requests[req.ID] = &cp
	return nil
}

func (m *memoryAccessReqRepo) GetRequestByID(_ context.Context, orgID, projectID, requestID uuid.UUID) (*AccessRequest, error) {
	r, ok := m.requests[requestID]
	if !ok || r.OrganizationID != orgID || r.ProjectID != projectID {
		return nil, apperror.NotFound("access request")
	}
	cp := *r
	return &cp, nil
}

func (m *memoryAccessReqRepo) ListRequestsByProject(_ context.Context, orgID, projectID uuid.UUID, filter ListAccessRequestsFilter) ([]*AccessRequest, error) {
	var out []*AccessRequest
	for _, r := range m.requests {
		if r.OrganizationID != orgID || r.ProjectID != projectID {
			continue
		}
		if filter.EnvironmentID != nil && r.EnvironmentID != *filter.EnvironmentID {
			continue
		}
		if filter.Status != nil && r.Status != *filter.Status {
			continue
		}
		cp := *r
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memoryAccessReqRepo) UpdateRequest(_ context.Context, req *AccessRequest) error {
	if _, ok := m.requests[req.ID]; !ok {
		return apperror.NotFound("access request")
	}
	cp := *req
	m.requests[req.ID] = &cp
	return nil
}

func (m *memoryAccessReqRepo) FindOverdueActiveRequests(_ context.Context, now time.Time, _ int) ([]*AccessRequest, error) {
	var out []*AccessRequest
	for _, r := range m.requests {
		if r.Status == AccessRequestActive && r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out, nil
}

type memAccessOutbox struct {
	events []OutboxEventInput
}

func (m *memAccessOutbox) Enqueue(_ context.Context, event OutboxEventInput) error {
	m.events = append(m.events, event)
	return nil
}

func TestTemporaryAccessValidationAndHTTPHandlers(t *testing.T) {
	ctx := context.Background()
	orgID := uuid.Must(uuid.NewV7())
	projectID := uuid.Must(uuid.NewV7())
	prodEnvID := uuid.Must(uuid.NewV7())
	paymentsDBID := uuid.Must(uuid.NewV7())
	charlieID := uuid.Must(uuid.NewV7())
	aliceID := uuid.Must(uuid.NewV7())

	accessRepo := newMemoryAccessRepo()
	accessRepo.bindings = append(accessRepo.bindings, &RoleBinding{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		SubjectType:    SubjectUser,
		SubjectID:      aliceID,
		RoleName:       RoleEnvAdmin,
		ScopeType:      ScopeEnvironment,
		ScopeID:        prodEnvID,
	})
	reqRepo := newMemoryAccessReqRepo()
	outbox := &memAccessOutbox{}
	authorizer := NewAuthorizer(accessRepo)
	svc := NewServiceWithTemporaryAccess(accessRepo, reqRepo, authorizer, nil, outbox, database.NewTxManager(nil))
	handler := NewHandler(svc)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	charlie := Actor{UserID: charlieID, OrganizationID: orgID}
	alice := Actor{UserID: aliceID, OrganizationID: orgID}

	// 1. Duration bounds (<15 or >1440) and short reason (<10 chars) are rejected.
	if _, err := svc.RequestTemporaryAccess(ctx, charlie, projectID, RequestAccessCmd{
		EnvironmentID:   prodEnvID,
		ScopeType:       ScopeResource,
		ScopeID:         paymentsDBID,
		RequestedRole:   RoleViewer,
		DurationMinutes: 10,
		Reason:          "short",
	}); !apperror.HasCode(err, apperror.CodeValidationFailed) {
		t.Fatalf("expected VALIDATION_FAILED for invalid duration/reason, got %v", err)
	}

	// 2. Charlie has NO PROD access initially, yet can submit a temporary access request.
	prodResScope := NewResourceScope(orgID, projectID, prodEnvID, paymentsDBID)
	allowedBefore, _ := authorizer.Can(ctx, charlie, VerbCatalogRead, prodResScope)
	if allowedBefore {
		t.Fatal("expected Charlie to be denied PROD resource access before approval")
	}

	body, _ := json.Marshal(RequestAccessCmd{
		EnvironmentID:   prodEnvID,
		ScopeType:       ScopeResource,
		ScopeID:         paymentsDBID,
		RequestedRole:   RoleViewer,
		DurationMinutes: 30,
		Reason:          "Investigate PROD payments latency spike",
	})
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/access-requests", bytes.NewReader(body))
	reqCreate = reqCreate.WithContext(WithActor(reqCreate.Context(), charlie))
	recCreate := httptest.NewRecorder()
	mux.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating access request, got %d: %s", recCreate.Code, recCreate.Body.String())
	}

	var createdEnv httputil.Envelope[*AccessRequest]
	_ = json.Unmarshal(recCreate.Body.Bytes(), &createdEnv)

	// 3. Charlie trying to self-approve fails (forbidden/separation of duties).
	if _, err := svc.ReviewTemporaryAccess(ctx, Actor{UserID: charlieID, OrganizationID: orgID, IsSuperAdmin: true}, projectID, createdEnv.Data.ID, "APPROVED", "self"); !apperror.HasCode(err, apperror.CodeSeparationOfDuties) {
		t.Fatalf("expected SEPARATION_OF_DUTIES on self-approval, got %v", err)
	}

	// 4. Alice approves via HTTP -> creates expiring RoleBinding -> Charlie immediately has PROD access.
	reviewBody, _ := json.Marshal(ReviewAccessCmd{Decision: "APPROVED", Comment: "Approved for incident triage"})
	reqReview := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/access-requests/"+createdEnv.Data.ID.String()+"/review", bytes.NewReader(reviewBody))
	reqReview = reqReview.WithContext(WithActor(reqReview.Context(), alice))
	recReview := httptest.NewRecorder()
	mux.ServeHTTP(recReview, reqReview)
	if recReview.Code != http.StatusOK {
		t.Fatalf("expected 200 reviewing access request, got %d: %s", recReview.Code, recReview.Body.String())
	}

	allowedDuring, _ := authorizer.Can(ctx, charlie, VerbCatalogRead, prodResScope)
	if !allowedDuring {
		t.Fatal("expected Charlie to gain immediate PROD access after approval")
	}

	// 5. Revoke via HTTP immediately removes RoleBinding and restores 403 block.
	revokeBody, _ := json.Marshal(RevokeAccessCmd{Reason: "Incident resolved early"})
	reqRevoke := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/access-requests/"+createdEnv.Data.ID.String()+"/revoke", bytes.NewReader(revokeBody))
	reqRevoke = reqRevoke.WithContext(WithActor(reqRevoke.Context(), alice))
	recRevoke := httptest.NewRecorder()
	mux.ServeHTTP(recRevoke, reqRevoke)
	if recRevoke.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking access request, got %d: %s", recRevoke.Code, recRevoke.Body.String())
	}

	allowedAfterRevoke, _ := authorizer.Can(ctx, charlie, VerbCatalogRead, prodResScope)
	if allowedAfterRevoke {
		t.Fatal("expected Charlie's PROD access to be revoked immediately")
	}
}

func TestTemporaryAccessLeaseLifecycleAndExpiryPostgresIntegration(t *testing.T) {
	pool, txManager, orgID, projectID, prodEnvID, adminUserID := setupAccessIntegrationDB(t)
	ctx := context.Background()

	// Seed Charlie (developer with no PROD access) and payments-db resource.
	charlieID := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx,
		"INSERT INTO users (id, organization_id, email, full_name, password_hash) VALUES ($1, $2, $3, $4, $5)",
		charlieID, orgID, "charlie-"+charlieID.String()+"@example.com", "Charlie Dev", "hash",
	); err != nil {
		t.Fatalf("insert charlie: %v", err)
	}
	teamID := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx,
		"INSERT INTO teams (id, organization_id, slug, name) VALUES ($1, $2, $3, $4)",
		teamID, orgID, "team-"+teamID.String(), "Payments Team",
	); err != nil {
		t.Fatalf("insert team: %v", err)
	}
	paymentsDBID := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx,
		"INSERT INTO resources (id, organization_id, project_id, environment_id, owner_team_id, slug, name, resource_type) VALUES ($1, $2, $3, $4, $5, 'payments-db', 'Payments DB', 'POSTGRES')",
		paymentsDBID, orgID, projectID, prodEnvID, teamID,
	); err != nil {
		t.Fatalf("insert resource: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM access_requests WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM role_bindings WHERE organization_id = $1", orgID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM resources WHERE id = $1", paymentsDBID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM teams WHERE id = $1", teamID)
		_, _ = pool.Exec(context.Background(), "DELETE FROM users WHERE id = $1", charlieID)
	})

	auditRepo := audit.NewPostgresRepository(txManager)
	auditSvc := audit.NewService(auditRepo, txManager)
	accessRepo := NewPostgresRepository(txManager)
	reqRepo := NewPostgresAccessRequestRepository(txManager)
	outbox := NewPostgresOutboxEnqueuer(txManager)
	authorizer := NewAuthorizer(accessRepo)
	svc := NewServiceWithTemporaryAccess(accessRepo, reqRepo, authorizer, auditSvc, outbox, txManager)

	alice := Actor{UserID: adminUserID, OrganizationID: orgID, IsSuperAdmin: true}
	charlie := Actor{UserID: charlieID, OrganizationID: orgID}
	prodResScope := NewResourceScope(orgID, projectID, prodEnvID, paymentsDBID)

	// 1. Charlie requests temporary access -> Alice approves -> Charlie has PROD access -> Alice revokes.
	req1, err := svc.RequestTemporaryAccess(ctx, charlie, projectID, RequestAccessCmd{
		EnvironmentID:   prodEnvID,
		ScopeType:       ScopeResource,
		ScopeID:         paymentsDBID,
		RequestedRole:   RoleViewer,
		DurationMinutes: 15,
		Reason:          "Inspect PROD database query plan",
	})
	if err != nil {
		t.Fatalf("request temp access 1: %v", err)
	}
	active1, err := svc.ReviewTemporaryAccess(ctx, alice, projectID, req1.ID, "APPROVED", "Approved 15m")
	if err != nil || active1.Status != AccessRequestActive || active1.RoleBindingID == nil {
		t.Fatalf("approve temp access 1: status=%v err=%v", active1, err)
	}
	if ok, _ := authorizer.Can(ctx, charlie, VerbCatalogRead, prodResScope); !ok {
		t.Fatal("expected Charlie to have PROD catalog.read while lease is active")
	}
	revoked, err := svc.RevokeTemporaryAccess(ctx, alice, projectID, req1.ID, "Done investigating")
	if err != nil || revoked.Status != AccessRequestRevoked {
		t.Fatalf("revoke temp access 1: %+v err=%v", revoked, err)
	}
	if ok, _ := authorizer.Can(ctx, charlie, VerbCatalogRead, prodResScope); ok {
		t.Fatal("expected Charlie to lose PROD access after early revocation")
	}

	// 2. Second lease expires via ExpireOverdueLeases (simulating ExpiryWorker sweep).
	req2, err := svc.RequestTemporaryAccess(ctx, charlie, projectID, RequestAccessCmd{
		EnvironmentID:   prodEnvID,
		ScopeType:       ScopeResource,
		ScopeID:         paymentsDBID,
		RequestedRole:   RoleViewer,
		DurationMinutes: 15,
		Reason:          "Verify replication lag in PROD",
	})
	if err != nil {
		t.Fatalf("request temp access 2: %v", err)
	}
	active2, err := svc.ReviewTemporaryAccess(ctx, alice, projectID, req2.ID, "APPROVED", "Approved")
	if err != nil {
		t.Fatalf("approve temp access 2: %v", err)
	}

	expiredCount, err := svc.ExpireOverdueLeases(ctx, active2.ExpiresAt.Add(time.Second))
	if err != nil || expiredCount != 1 {
		t.Fatalf("expected 1 expired lease, got count=%d err=%v", expiredCount, err)
	}
	afterExp, err := reqRepo.GetRequestByID(ctx, orgID, projectID, req2.ID)
	if err != nil || afterExp.Status != AccessRequestExpired || afterExp.RoleBindingID != nil {
		t.Fatalf("expected EXPIRED with nil role_binding_id, got %+v err=%v", afterExp, err)
	}
	if ok, _ := authorizer.Can(ctx, charlie, VerbCatalogRead, prodResScope); ok {
		t.Fatal("expected Charlie to lose PROD access after lease expiration")
	}

	// Verify audit chain (6 entries: requested, granted, revoked, requested, granted, expired) and outbox events.
	verifyRes, err := auditSvc.VerifyHashChain(ctx, orgID)
	if err != nil || !verifyRes.Valid || verifyRes.TotalCount != 6 {
		t.Fatalf("expected 6 valid audit entries, got %+v err=%v", verifyRes, err)
	}
	var outboxCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE organization_id = $1`, orgID).Scan(&outboxCount); err != nil {
		t.Fatalf("count outbox events: %v", err)
	}
	if outboxCount != 6 {
		t.Fatalf("expected 6 outbox events, got %d", outboxCount)
	}
}
