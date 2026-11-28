CREATE TABLE change_requests (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    target_type TEXT NOT NULL CHECK (target_type IN ('SERVICE_CONFIG', 'RESOURCE_METADATA', 'SECRET_ROTATION')),
    target_id UUID NOT NULL,
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'APPLYING', 'APPLIED', 'FAILED', 'ROLLED_BACK', 'CANCELLED')),
    risk_level TEXT NOT NULL DEFAULT 'LOW' CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_score INT NOT NULL DEFAULT 0 CHECK (risk_score >= 0),
    proposed_changes JSONB NOT NULL,
    impact_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    required_approvals INT NOT NULL DEFAULT 0 CHECK (required_approvals >= 0),
    requested_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    applied_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    applied_at TIMESTAMPTZ NULL,
    rolled_back_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    rolled_back_at TIMESTAMPTZ NULL,
    rollback_change_request_id UUID NULL REFERENCES change_requests(id) ON DELETE SET NULL,
    failure_reason TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_change_requests_org_idempotency UNIQUE (organization_id, idempotency_key)
);

CREATE INDEX idx_change_requests_proj_status ON change_requests (project_id, status, created_at DESC);
CREATE INDEX idx_change_requests_target ON change_requests (target_type, target_id);

CREATE TABLE approvals (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    change_request_id UUID NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
    approver_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    approver_role TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
    comment TEXT NOT NULL DEFAULT '',
    decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_approvals_change_user UNIQUE (change_request_id, approver_user_id)
);

CREATE INDEX idx_approvals_change_id ON approvals (change_request_id);

ALTER TABLE config_versions
    ADD CONSTRAINT fk_config_versions_change_request
    FOREIGN KEY (change_request_id) REFERENCES change_requests(id) ON DELETE SET NULL;
