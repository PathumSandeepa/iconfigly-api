DROP INDEX IF EXISTS idx_secret_leases_access_req;
DROP INDEX IF EXISTS idx_secret_leases_active_expiry;
DROP TABLE IF EXISTS secret_leases;

ALTER TABLE secret_refs
    DROP CONSTRAINT IF EXISTS chk_secret_refs_max_lease_ttl,
    DROP CONSTRAINT IF EXISTS chk_secret_refs_engine_type,
    DROP COLUMN IF EXISTS max_lease_ttl_seconds,
    DROP COLUMN IF EXISTS dynamic_role_name,
    DROP COLUMN IF EXISTS engine_type;
