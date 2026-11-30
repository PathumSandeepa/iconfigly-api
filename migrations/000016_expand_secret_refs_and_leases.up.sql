ALTER TABLE secret_refs
    ADD COLUMN engine_type TEXT NOT NULL DEFAULT 'KV_V2'
        CONSTRAINT chk_secret_refs_engine_type CHECK (engine_type IN ('KV_V2', 'DATABASE_DYNAMIC')),
    ADD COLUMN dynamic_role_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN max_lease_ttl_seconds INT NOT NULL DEFAULT 86400
        CONSTRAINT chk_secret_refs_max_lease_ttl CHECK (max_lease_ttl_seconds >= 300 AND max_lease_ttl_seconds <= 86400);

CREATE TABLE secret_leases (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    access_request_id UUID NULL REFERENCES access_requests(id) ON DELETE SET NULL,
    secret_ref_id UUID NOT NULL REFERENCES secret_refs(id) ON DELETE RESTRICT,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_type TEXT NOT NULL CHECK (provider_type IN ('MOCK', 'OPENBAO')),
    openbao_lease_id TEXT NOT NULL UNIQUE,
    ephemeral_username TEXT NOT NULL,
    lease_ttl_seconds INT NOT NULL CHECK (lease_ttl_seconds > 0),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'EXPIRED', 'REVOKED', 'REVOCATION_FAILED')),
    revocation_attempts INT NOT NULL DEFAULT 0 CHECK (revocation_attempts >= 0),
    last_error TEXT NOT NULL DEFAULT '',
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_secret_leases_active_expiry
    ON secret_leases (expires_at)
    WHERE status IN ('ACTIVE', 'REVOCATION_FAILED');

CREATE INDEX idx_secret_leases_access_req
    ON secret_leases (access_request_id);
