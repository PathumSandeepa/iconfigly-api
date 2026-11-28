CREATE TABLE config_items (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    config_key TEXT NOT NULL,
    value_type TEXT NOT NULL DEFAULT 'STRING' CHECK (value_type IN ('STRING', 'NUMBER', 'BOOLEAN', 'JSON')),
    description TEXT NOT NULL DEFAULT '',
    current_version_number INT NOT NULL DEFAULT 1 CHECK (current_version_number >= 1),
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_config_items_env_svc_key UNIQUE (environment_id, service_id, config_key)
);

CREATE INDEX idx_config_items_service_env ON config_items (service_id, environment_id);

CREATE TABLE config_versions (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    config_item_id UUID NOT NULL REFERENCES config_items(id) ON DELETE CASCADE,
    version_number INT NOT NULL CHECK (version_number >= 1),
    config_value TEXT NOT NULL,
    change_request_id UUID NULL,
    rollback_from_version INT NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_config_versions_item_ver UNIQUE (config_item_id, version_number)
);

CREATE INDEX idx_config_versions_item_ver ON config_versions (config_item_id, version_number DESC);
