ALTER TABLE config_versions DROP CONSTRAINT IF EXISTS fk_config_versions_change_request;
DROP TABLE IF EXISTS approvals CASCADE;
DROP TABLE IF EXISTS change_requests CASCADE;
