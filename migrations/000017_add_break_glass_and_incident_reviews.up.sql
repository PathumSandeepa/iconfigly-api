ALTER TABLE access_requests
    ADD COLUMN is_break_glass BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN incident_ticket_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN post_incident_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED'
        CONSTRAINT chk_access_requests_post_incident_status CHECK (post_incident_status IN ('NOT_REQUIRED', 'PENDING_REVIEW', 'REVIEWED', 'FLAGGED')),
    ADD COLUMN post_incident_notes TEXT NOT NULL DEFAULT '',
    ADD COLUMN post_incident_reviewed_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN post_incident_reviewed_at TIMESTAMPTZ NULL,
    ADD CONSTRAINT chk_access_requests_break_glass_ticket CHECK (NOT is_break_glass OR length(trim(incident_ticket_id)) >= 4);

CREATE INDEX idx_access_requests_pending_post_mortem
    ON access_requests (project_id, created_at DESC)
    WHERE post_incident_status = 'PENDING_REVIEW';
