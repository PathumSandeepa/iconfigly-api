CREATE TABLE service_rollouts (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    change_request_id UUID NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    expected_config_version INT NOT NULL DEFAULT 0,
    expected_resource_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    expected_secret_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    total_instances INT NOT NULL DEFAULT 0,
    updated_instances INT NOT NULL DEFAULT 0,
    drifted_instances INT NOT NULL DEFAULT 0,
    stale_instances INT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'IN_PROGRESS' CONSTRAINT chk_service_rollouts_status CHECK (status IN ('IN_PROGRESS', 'COMPLETED', 'STALLED', 'SUPERSEDED')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ NULL,
    stalled_alerted_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_service_rollouts_cr_service UNIQUE (change_request_id, service_id)
);

CREATE INDEX idx_service_rollouts_in_progress
    ON service_rollouts (service_id, environment_id)
    WHERE status = 'IN_PROGRESS';
