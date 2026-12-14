CREATE TABLE instance_heartbeats (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    client_type TEXT NOT NULL CONSTRAINT chk_instance_heartbeats_client_type CHECK (client_type IN ('CLI', 'SDK_JS', 'SDK_GO', 'SDK_JAVA', 'K8S_OPERATOR')),
    client_version TEXT NOT NULL DEFAULT '1.0.0',
    deployment_version TEXT NOT NULL DEFAULT '',
    active_config_version INT NOT NULL DEFAULT 0,
    active_resource_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    active_secret_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    bundle_checksum TEXT NOT NULL DEFAULT '',
    drift_status TEXT NOT NULL DEFAULT 'IN_SYNC' CONSTRAINT chk_instance_heartbeats_drift_status CHECK (drift_status IN ('IN_SYNC', 'DRIFTED', 'STALE', 'DEREGISTERED')),
    drift_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deregistered_at TIMESTAMPTZ NULL,
    CONSTRAINT uq_instance_heartbeats_env_svc_inst UNIQUE (environment_id, service_id, instance_id)
);

CREATE INDEX idx_heartbeats_service_env_active
    ON instance_heartbeats (service_id, environment_id, drift_status)
    WHERE drift_status <> 'DEREGISTERED';

CREATE INDEX idx_heartbeats_stale_sweep
    ON instance_heartbeats (last_seen_at)
    WHERE drift_status IN ('IN_SYNC', 'DRIFTED');
