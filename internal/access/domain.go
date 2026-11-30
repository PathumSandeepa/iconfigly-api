package access

import (
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type RoleName string

const (
	RoleOrgAdmin    RoleName = "ORG_ADMIN"
	RoleEnvAdmin    RoleName = "ENV_ADMIN"
	RoleServiceLead RoleName = "SERVICE_LEAD"
	RoleDeveloper   RoleName = "DEVELOPER"
	RoleViewer      RoleName = "VIEWER"
)

type PermissionVerb string

const (
	VerbOrgManage        PermissionVerb = "org.manage"
	VerbCatalogRead      PermissionVerb = "catalog.read"
	VerbCatalogWrite     PermissionVerb = "catalog.write"
	VerbConfigRead       PermissionVerb = "config.read"
	VerbConfigWrite      PermissionVerb = "config.write"
	VerbSecretRefResolve PermissionVerb = "secretref.resolve"
	VerbChangeRequest    PermissionVerb = "change.request"
	VerbChangeApprove    PermissionVerb = "change.approve"
	VerbChangeApply      PermissionVerb = "change.apply"
	VerbAccessRead       PermissionVerb = "access.read"
	VerbAccessManage     PermissionVerb = "access.manage"
	VerbAccessRequest    PermissionVerb = "access.request"
	VerbAccessApprove    PermissionVerb = "access.approve"
	VerbAuditRead        PermissionVerb = "audit.read"
)

type ScopeType string

const (
	ScopeOrg         ScopeType = "ORG"
	ScopeProject     ScopeType = "PROJECT"
	ScopeEnvironment ScopeType = "ENVIRONMENT"
	ScopeService     ScopeType = "SERVICE"
	ScopeResource    ScopeType = "RESOURCE"
)

type SubjectType string

const (
	SubjectUser SubjectType = "USER"
	SubjectTeam SubjectType = "TEAM"
)

type Actor struct {
	UserID         uuid.UUID   `json:"user_id"`
	OrganizationID uuid.UUID   `json:"organization_id"`
	Email          string      `json:"email"`
	IsSuperAdmin   bool        `json:"is_super_admin"`
	TeamIDs        []uuid.UUID `json:"team_ids"`
	LeadTeamIDs    []uuid.UUID `json:"lead_team_ids"`
	AuthMethod     string      `json:"auth_method"`
	CSRFToken      string      `json:"csrf_token"`
	ClientIP       string      `json:"client_ip"`
}

type ScopeRef struct {
	Type ScopeType `json:"type"`
	ID   uuid.UUID `json:"id"`
}

type Scope struct {
	Type           ScopeType  `json:"type"`
	ID             uuid.UUID  `json:"id"`
	OrganizationID uuid.UUID  `json:"organization_id"`
	ProjectID      *uuid.UUID `json:"project_id,omitempty"`
	EnvironmentID  *uuid.UUID `json:"environment_id,omitempty"`
}

func NewOrgScope(orgID uuid.UUID) Scope {
	return Scope{
		Type:           ScopeOrg,
		ID:             orgID,
		OrganizationID: orgID,
	}
}

func NewProjectScope(orgID, projectID uuid.UUID) Scope {
	return Scope{
		Type:           ScopeProject,
		ID:             projectID,
		OrganizationID: orgID,
		ProjectID:      &projectID,
	}
}

func NewEnvironmentScope(orgID, projectID, envID uuid.UUID) Scope {
	return Scope{
		Type:           ScopeEnvironment,
		ID:             envID,
		OrganizationID: orgID,
		ProjectID:      &projectID,
		EnvironmentID:  &envID,
	}
}

func NewServiceScope(orgID, projectID, envID, serviceID uuid.UUID) Scope {
	return Scope{
		Type:           ScopeService,
		ID:             serviceID,
		OrganizationID: orgID,
		ProjectID:      &projectID,
		EnvironmentID:  &envID,
	}
}

func NewResourceScope(orgID, projectID, envID, resourceID uuid.UUID) Scope {
	return Scope{
		Type:           ScopeResource,
		ID:             resourceID,
		OrganizationID: orgID,
		ProjectID:      &projectID,
		EnvironmentID:  &envID,
	}
}

func (s Scope) Ancestors() []ScopeRef {
	var list []ScopeRef
	list = append(list, ScopeRef{Type: s.Type, ID: s.ID})

	if s.Type == ScopeService || s.Type == ScopeResource {
		if s.EnvironmentID != nil {
			list = append(list, ScopeRef{Type: ScopeEnvironment, ID: *s.EnvironmentID})
		}
		if s.ProjectID != nil {
			list = append(list, ScopeRef{Type: ScopeProject, ID: *s.ProjectID})
		}
		list = append(list, ScopeRef{Type: ScopeOrg, ID: s.OrganizationID})
		return list
	}

	if s.Type == ScopeEnvironment {
		if s.ProjectID != nil {
			list = append(list, ScopeRef{Type: ScopeProject, ID: *s.ProjectID})
		}
		list = append(list, ScopeRef{Type: ScopeOrg, ID: s.OrganizationID})
		return list
	}

	if s.Type == ScopeProject {
		list = append(list, ScopeRef{Type: ScopeOrg, ID: s.OrganizationID})
		return list
	}

	return list
}

type RoleBinding struct {
	ID             uuid.UUID   `json:"id"`
	OrganizationID uuid.UUID   `json:"organization_id"`
	SubjectType    SubjectType `json:"subject_type"`
	SubjectID      uuid.UUID   `json:"subject_id"`
	RoleName       RoleName    `json:"role_name"`
	ScopeType      ScopeType   `json:"scope_type"`
	ScopeID        uuid.UUID   `json:"scope_id"`
	GrantedBy      *uuid.UUID  `json:"granted_by,omitempty"`
	ExpiresAt      *time.Time  `json:"expires_at,omitempty"`
	CreatedAt      time.Time   `json:"created_at"`
}

func (b *RoleBinding) IsExpired(now time.Time) bool {
	if b.ExpiresAt == nil {
		return false
	}
	return !b.ExpiresAt.After(now)
}

type EffectiveGrant struct {
	BindingID   uuid.UUID   `json:"binding_id"`
	SubjectType SubjectType `json:"subject_type"`
	SubjectID   uuid.UUID   `json:"subject_id"`
	RoleName    RoleName    `json:"role_name"`
	ScopeType   ScopeType   `json:"scope_type"`
	ScopeID     uuid.UUID   `json:"scope_id"`
	Source      string      `json:"source"`
	GrantedBy   *uuid.UUID  `json:"granted_by,omitempty"`
	ExpiresAt   *time.Time  `json:"expires_at,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
}

type TargetAccessInspection struct {
	ScopeType  ScopeType        `json:"scope_type"`
	ScopeID    uuid.UUID        `json:"scope_id"`
	UserGrants []EffectiveGrant `json:"user_grants"`
	TeamGrants []EffectiveGrant `json:"team_grants"`
}

func HasPermission(role RoleName, verb PermissionVerb, targetScopeType ScopeType) bool {
	switch role {
	case RoleOrgAdmin:
		return true

	case RoleEnvAdmin:
		switch verb {
		case VerbCatalogRead, VerbCatalogWrite, VerbConfigRead, VerbConfigWrite, VerbSecretRefResolve,
			VerbChangeRequest, VerbChangeApprove, VerbChangeApply, VerbAccessRead, VerbAccessRequest, VerbAccessApprove, VerbAuditRead:
			return true
		case VerbAccessManage:
			return targetScopeType == ScopeEnvironment || targetScopeType == ScopeResource
		default:
			return false
		}

	case RoleServiceLead:
		switch verb {
		case VerbCatalogRead, VerbCatalogWrite, VerbConfigRead, VerbConfigWrite, VerbSecretRefResolve,
			VerbChangeRequest, VerbChangeApprove, VerbChangeApply, VerbAccessRead, VerbAccessRequest, VerbAccessApprove, VerbAuditRead:
			return true
		case VerbAccessManage:
			return targetScopeType == ScopeService
		default:
			return false
		}

	case RoleDeveloper:
		switch verb {
		case VerbCatalogRead, VerbConfigRead, VerbChangeRequest, VerbAccessRead, VerbAccessRequest:
			return true
		default:
			return false
		}

	case RoleViewer:
		switch verb {
		case VerbCatalogRead, VerbConfigRead, VerbAccessRead, VerbAccessRequest, VerbAuditRead:
			return true
		default:
			return false
		}

	default:
		return false
	}
}

func IsValidRole(role RoleName) bool {
	switch role {
	case RoleOrgAdmin, RoleEnvAdmin, RoleServiceLead, RoleDeveloper, RoleViewer:
		return true
	default:
		return false
	}
}

func IsValidScopeType(st ScopeType) bool {
	switch st {
	case ScopeOrg, ScopeProject, ScopeEnvironment, ScopeService, ScopeResource:
		return true
	default:
		return false
	}
}

func IsValidSubjectType(st SubjectType) bool {
	switch st {
	case SubjectUser, SubjectTeam:
		return true
	default:
		return false
	}
}

const (
	minTempAccessDurationMinutes = 15
	maxTempAccessDurationMinutes = 1440
	minAccessReasonLength        = 10
	maxAccessReasonLength        = 2000
)

type AccessRequestStatus string

const (
	AccessRequestPending  AccessRequestStatus = "PENDING"
	AccessRequestActive   AccessRequestStatus = "ACTIVE"
	AccessRequestRejected AccessRequestStatus = "REJECTED"
	AccessRequestExpired  AccessRequestStatus = "EXPIRED"
	AccessRequestRevoked  AccessRequestStatus = "REVOKED"
)

func IsValidAccessRequestStatus(st AccessRequestStatus) bool {
	switch st {
	case AccessRequestPending, AccessRequestActive, AccessRequestRejected, AccessRequestExpired, AccessRequestRevoked:
		return true
	default:
		return false
	}
}

func IsValidTemporaryRole(role RoleName) bool {
	switch role {
	case RoleViewer, RoleDeveloper, RoleServiceLead:
		return true
	default:
		return false
	}
}

func IsValidAccessRequestScopeType(st ScopeType) bool {
	switch st {
	case ScopeEnvironment, ScopeService, ScopeResource:
		return true
	default:
		return false
	}
}

// AccessRequest represents a request for time-boxed RBAC elevation on an Environment, Service, or Resource.
type AccessRequest struct {
	ID              uuid.UUID           `json:"id"`
	OrganizationID  uuid.UUID           `json:"organization_id"`
	ProjectID       uuid.UUID           `json:"project_id"`
	EnvironmentID   uuid.UUID           `json:"environment_id"`
	RequesterUserID uuid.UUID           `json:"requester_user_id"`
	ScopeType       ScopeType           `json:"scope_type"`
	ScopeID         uuid.UUID           `json:"scope_id"`
	RequestedRole   RoleName            `json:"requested_role"`
	DurationMinutes int                 `json:"duration_minutes"`
	Reason          string              `json:"reason"`
	Status          AccessRequestStatus `json:"status"`
	ReviewedBy      *uuid.UUID          `json:"reviewed_by,omitempty"`
	ReviewComment   string              `json:"review_comment,omitempty"`
	ReviewedAt      *time.Time          `json:"reviewed_at,omitempty"`
	RoleBindingID   *uuid.UUID          `json:"role_binding_id,omitempty"`
	SecretLeaseID   *string             `json:"secret_lease_id,omitempty"`
	ExpiresAt       *time.Time          `json:"expires_at,omitempty"`
	RevokedAt       *time.Time          `json:"revoked_at,omitempty"`
	CreatedAt       time.Time           `json:"created_at"`
	UpdatedAt       time.Time           `json:"updated_at"`
}

// NewAccessRequest constructs and validates a pending time-boxed access request.
func NewAccessRequest(
	orgID, projectID, envID, requesterUserID uuid.UUID,
	scopeType ScopeType,
	scopeID uuid.UUID,
	requestedRole RoleName,
	durationMinutes int,
	reason string,
) (*AccessRequest, error) {
	fieldErrors := make(map[string]string)

	if envID == uuid.Nil {
		fieldErrors["environment_id"] = "is required"
	}
	if !IsValidAccessRequestScopeType(scopeType) {
		fieldErrors["scope_type"] = "must be ENVIRONMENT, SERVICE, or RESOURCE"
	}
	if scopeID == uuid.Nil {
		fieldErrors["scope_id"] = "is required"
	}
	if !IsValidTemporaryRole(requestedRole) {
		fieldErrors["requested_role"] = "must be VIEWER, DEVELOPER, or SERVICE_LEAD"
	}
	if durationMinutes < minTempAccessDurationMinutes || durationMinutes > maxTempAccessDurationMinutes {
		fieldErrors["duration_minutes"] = "must be between 15 and 1440 minutes"
	}

	trimmedReason := strings.TrimSpace(reason)
	if len(trimmedReason) < minAccessReasonLength || len(trimmedReason) > maxAccessReasonLength {
		fieldErrors["reason"] = "must be between 10 and 2000 characters"
	}

	if len(fieldErrors) > 0 {
		return nil, apperror.Validation("invalid temporary access request", fieldErrors)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return &AccessRequest{
		ID:              uuid.Must(uuid.NewV7()),
		OrganizationID:  orgID,
		ProjectID:       projectID,
		EnvironmentID:   envID,
		RequesterUserID: requesterUserID,
		ScopeType:       scopeType,
		ScopeID:         scopeID,
		RequestedRole:   requestedRole,
		DurationMinutes: durationMinutes,
		Reason:          trimmedReason,
		Status:          AccessRequestPending,
		CreatedAt:       now,
		UpdatedAt:       now,
	}, nil
}

// ValidateApproval enforces pending state and Separation of Duties (approver != requester).
func (r *AccessRequest) ValidateApproval(approverID uuid.UUID, _ time.Time) error {
	if r.Status != AccessRequestPending {
		return apperror.Conflict("only pending access requests can be reviewed")
	}
	if approverID == r.RequesterUserID {
		return apperror.SeparationOfDuties("separation of duties prohibits approving or rejecting your own temporary access request")
	}
	return nil
}

// DynamicSecretRefInfo carries the minimal metadata needed by access.Service
// to issue an ephemeral database credential lease for a resource.
type DynamicSecretRefInfo struct {
	ID                 uuid.UUID
	ProviderType       string
	SecretURI          string
	DynamicRoleName    string
	MaxLeaseTTLSeconds int
	ResourceHost       string
	ResourcePort       int
	ResourceDatabase   string
}

// SecretLeaseRecord mirrors a row in secret_leases without ever storing raw passwords.
type SecretLeaseRecord struct {
	ID                 uuid.UUID  `json:"id"`
	OrganizationID     uuid.UUID  `json:"organization_id"`
	ProjectID          uuid.UUID  `json:"project_id"`
	EnvironmentID      uuid.UUID  `json:"environment_id"`
	AccessRequestID    *uuid.UUID `json:"access_request_id,omitempty"`
	SecretRefID        uuid.UUID  `json:"secret_ref_id"`
	UserID             uuid.UUID  `json:"user_id"`
	ProviderType       string     `json:"provider_type"`
	OpenBaoLeaseID     string     `json:"openbao_lease_id"`
	EphemeralUsername  string     `json:"ephemeral_username"`
	LeaseTTLSeconds    int        `json:"lease_ttl_seconds"`
	Status             string     `json:"status"`
	RevocationAttempts int        `json:"revocation_attempts"`
	LastError          string     `json:"last_error,omitempty"`
	IssuedAt           time.Time  `json:"issued_at"`
	ExpiresAt          time.Time  `json:"expires_at"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
}

// EphemeralCredentialsDTO is returned once over HTTPS when a requester fetches
// dynamic OpenBao database credentials for an active AccessRequest.
type EphemeralCredentialsDTO struct {
	LeaseID           string    `json:"lease_id"`
	SecretLeaseID     uuid.UUID `json:"secret_lease_id"`
	Username          string    `json:"username"`
	Password          string    `json:"password"`
	Host              string    `json:"host"`
	Port              int       `json:"port"`
	DatabaseName      string    `json:"database_name"`
	TTLSeconds        int       `json:"ttl_seconds"`
	ExpiresAt         time.Time `json:"expires_at"`
	ConnectionCommand string    `json:"connection_command"`
}
