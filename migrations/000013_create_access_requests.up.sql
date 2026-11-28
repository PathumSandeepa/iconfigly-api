CREATE TABLE access_requests (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    requester_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('ENVIRONMENT', 'SERVICE', 'RESOURCE')),
    scope_id UUID NOT NULL,
    requested_role TEXT NOT NULL CHECK (requested_role IN ('VIEWER', 'DEVELOPER', 'SERVICE_LEAD')),
    duration_minutes INT NOT NULL CHECK (duration_minutes >= 15 AND duration_minutes <= 1440),
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACTIVE', 'REJECTED', 'EXPIRED', 'REVOKED')),
    reviewed_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    review_comment TEXT NOT NULL DEFAULT '',
    reviewed_at TIMESTAMPTZ NULL,
    role_binding_id UUID NULL REFERENCES role_bindings(id) ON DELETE SET NULL,
    secret_lease_id TEXT NULL,
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_access_requests_proj_status ON access_requests (project_id, status, created_at DESC);
CREATE INDEX idx_access_requests_active_expiry ON access_requests (expires_at) WHERE status = 'ACTIVE';
