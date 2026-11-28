CREATE TABLE secret_refs (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    resource_id UUID NULL REFERENCES resources(id) ON DELETE CASCADE,
    service_id UUID NULL REFERENCES services(id) ON DELETE CASCADE,
    ref_key TEXT NOT NULL,
    provider_type TEXT NOT NULL DEFAULT 'MOCK' CHECK (provider_type IN ('MOCK', 'OPENBAO')),
    secret_uri TEXT NOT NULL,
    version_hint INT NOT NULL DEFAULT 1 CHECK (version_hint >= 1),
    rotation_interval_days INT NULL CHECK (rotation_interval_days IS NULL OR rotation_interval_days > 0),
    last_rotated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_secret_refs_target CHECK (resource_id IS NOT NULL OR service_id IS NOT NULL),
    CONSTRAINT uq_secret_refs_target_key UNIQUE NULLS NOT DISTINCT (environment_id, resource_id, service_id, ref_key)
);

CREATE INDEX idx_secret_refs_resource_env ON secret_refs (resource_id, environment_id);
CREATE INDEX idx_secret_refs_service_env ON secret_refs (service_id, environment_id);
