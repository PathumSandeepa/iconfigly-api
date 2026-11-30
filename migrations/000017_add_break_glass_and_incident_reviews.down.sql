DROP INDEX IF EXISTS idx_access_requests_pending_post_mortem;

ALTER TABLE access_requests
    DROP CONSTRAINT IF EXISTS chk_access_requests_break_glass_ticket,
    DROP CONSTRAINT IF EXISTS chk_access_requests_post_incident_status,
    DROP COLUMN IF EXISTS post_incident_reviewed_at,
    DROP COLUMN IF EXISTS post_incident_reviewed_by,
    DROP COLUMN IF EXISTS post_incident_notes,
    DROP COLUMN IF EXISTS post_incident_status,
    DROP COLUMN IF EXISTS incident_ticket_id,
    DROP COLUMN IF EXISTS is_break_glass;
