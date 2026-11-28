package notification

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type postgresRepository struct {
	txManager *database.TxManager
}

func NewPostgresRepository(txManager *database.TxManager) Repository {
	return &postgresRepository{txManager: txManager}
}

func (r *postgresRepository) EnqueueOutbox(ctx context.Context, ev *OutboxEvent) error {
	conn := r.txManager.Conn(ctx)

	payloadBytes, err := json.Marshal(ev.Payload)
	if err != nil {
		return fmt.Errorf("marshal outbox payload: %w", err)
	}

	const query = `
		INSERT INTO outbox_events (
			id, organization_id, project_id, environment_id, event_type,
			payload, status, attempts, max_attempts, last_error, next_attempt_at, processed_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`
	_, err = conn.Exec(ctx, query,
		ev.ID,
		ev.OrganizationID,
		ev.ProjectID,
		ev.EnvironmentID,
		ev.EventType,
		payloadBytes,
		string(ev.Status),
		ev.Attempts,
		ev.MaxAttempts,
		ev.LastError,
		ev.NextAttemptAt,
		ev.ProcessedAt,
		ev.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert outbox event: %w", err)
	}
	return nil
}

func (r *postgresRepository) ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]*OutboxEvent, error) {
	if limit <= 0 {
		limit = 20
	}

	var claimed []*OutboxEvent
	err := r.txManager.WithTx(ctx, func(txCtx context.Context) error {
		conn := r.txManager.Conn(txCtx)
		const query = `
			WITH claimed AS (
				SELECT id
				FROM outbox_events
				WHERE status = 'PENDING' AND next_attempt_at <= $1
				ORDER BY next_attempt_at ASC, created_at ASC
				LIMIT $2
				FOR UPDATE SKIP LOCKED
			)
			UPDATE outbox_events o
			SET status = 'PROCESSING'
			FROM claimed
			WHERE o.id = claimed.id
			RETURNING o.id, o.organization_id, o.project_id, o.environment_id, o.event_type,
			          o.payload, o.status, o.attempts, o.max_attempts, COALESCE(o.last_error, ''),
			          o.next_attempt_at, o.processed_at, o.created_at
		`
		rows, err := conn.Query(txCtx, query, now.UTC(), limit)
		if err != nil {
			return fmt.Errorf("claim pending outbox batch: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			ev, err := scanOutboxEvent(rows)
			if err != nil {
				return err
			}
			claimed = append(claimed, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if claimed == nil {
		claimed = []*OutboxEvent{}
	}
	return claimed, nil
}

func (r *postgresRepository) MarkDelivered(ctx context.Context, eventID uuid.UUID, processedAt time.Time) error {
	conn := r.txManager.Conn(ctx)
	const query = `
		UPDATE outbox_events
		SET status = 'DELIVERED', processed_at = $2, last_error = ''
		WHERE id = $1
	`
	if _, err := conn.Exec(ctx, query, eventID, processedAt.UTC()); err != nil {
		return fmt.Errorf("mark outbox delivered: %w", err)
	}
	return nil
}

func (r *postgresRepository) ScheduleRetry(
	ctx context.Context,
	eventID uuid.UUID,
	attempts int,
	nextAttemptAt time.Time,
	lastError string,
) error {
	conn := r.txManager.Conn(ctx)
	const query = `
		UPDATE outbox_events
		SET status = 'PENDING', attempts = $2, next_attempt_at = $3, last_error = $4
		WHERE id = $1
	`
	if _, err := conn.Exec(ctx, query, eventID, attempts, nextAttemptAt.UTC(), lastError); err != nil {
		return fmt.Errorf("schedule outbox retry: %w", err)
	}
	return nil
}

func (r *postgresRepository) MarkDeadLetter(
	ctx context.Context,
	eventID uuid.UUID,
	attempts int,
	processedAt time.Time,
	lastError string,
) error {
	conn := r.txManager.Conn(ctx)
	const query = `
		UPDATE outbox_events
		SET status = 'DEAD_LETTER', attempts = $2, processed_at = $3, last_error = $4
		WHERE id = $1
	`
	if _, err := conn.Exec(ctx, query, eventID, attempts, processedAt.UTC(), lastError); err != nil {
		return fmt.Errorf("mark outbox dead letter: %w", err)
	}
	return nil
}

func (r *postgresRepository) CreateRule(ctx context.Context, rule *NotificationRule) error {
	conn := r.txManager.Conn(ctx)

	channels := make([]string, 0, len(rule.Channels))
	for _, ch := range rule.Channels {
		channels = append(channels, string(ch))
	}
	eventTypes := rule.EventTypes
	if eventTypes == nil {
		eventTypes = []string{}
	}
	teamIDs := rule.TargetTeamIDs
	if teamIDs == nil {
		teamIDs = []uuid.UUID{}
	}

	var secretBytes []byte
	if len(rule.WebhookSecretEncrypted) > 0 {
		secretBytes = rule.WebhookSecretEncrypted
	}

	const query = `
		INSERT INTO notification_rules (
			id, organization_id, project_id, name, event_types, environment_id,
			channels, target_team_ids, webhook_url, webhook_secret_encrypted,
			is_enabled, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`
	_, err := conn.Exec(ctx, query,
		rule.ID,
		rule.OrganizationID,
		rule.ProjectID,
		rule.Name,
		eventTypes,
		rule.EnvironmentID,
		channels,
		teamIDs,
		rule.WebhookURL,
		secretBytes,
		rule.IsEnabled,
		rule.CreatedAt,
		rule.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert notification rule: %w", err)
	}
	return nil
}

func (r *postgresRepository) GetRuleByID(ctx context.Context, orgID, projectID, ruleID uuid.UUID) (*NotificationRule, error) {
	conn := r.txManager.Conn(ctx)
	const query = `
		SELECT id, organization_id, project_id, name, event_types, environment_id,
		       channels, target_team_ids, COALESCE(webhook_url, ''), webhook_secret_encrypted,
		       is_enabled, created_at, updated_at
		FROM notification_rules
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`
	rule, err := scanRule(conn.QueryRow(ctx, query, orgID, projectID, ruleID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("notification rule")
		}
		return nil, err
	}
	return rule, nil
}

func (r *postgresRepository) ListRulesByProject(ctx context.Context, orgID, projectID uuid.UUID) ([]*NotificationRule, error) {
	conn := r.txManager.Conn(ctx)
	const query = `
		SELECT id, organization_id, project_id, name, event_types, environment_id,
		       channels, target_team_ids, COALESCE(webhook_url, ''), webhook_secret_encrypted,
		       is_enabled, created_at, updated_at
		FROM notification_rules
		WHERE organization_id = $1 AND project_id = $2
		ORDER BY created_at DESC
	`
	rows, err := conn.Query(ctx, query, orgID, projectID)
	if err != nil {
		return nil, fmt.Errorf("list notification rules: %w", err)
	}
	defer rows.Close()

	var rules []*NotificationRule
	for rows.Next() {
		rule, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []*NotificationRule{}
	}
	return rules, nil
}

func (r *postgresRepository) ListMatchingRules(
	ctx context.Context,
	orgID uuid.UUID,
	projectID, envID *uuid.UUID,
	eventType string,
) ([]*NotificationRule, error) {
	conn := r.txManager.Conn(ctx)
	const query = `
		SELECT id, organization_id, project_id, name, event_types, environment_id,
		       channels, target_team_ids, COALESCE(webhook_url, ''), webhook_secret_encrypted,
		       is_enabled, created_at, updated_at
		FROM notification_rules
		WHERE organization_id = $1
		  AND is_enabled = true
		  AND ($2 = ANY(event_types) OR '*' = ANY(event_types))
		  AND ($3::uuid IS NULL OR project_id = $3)
		  AND (environment_id IS NULL OR ($4::uuid IS NOT NULL AND environment_id = $4))
		ORDER BY created_at ASC
	`
	rows, err := conn.Query(ctx, query, orgID, eventType, projectID, envID)
	if err != nil {
		return nil, fmt.Errorf("list matching notification rules: %w", err)
	}
	defer rows.Close()

	var rules []*NotificationRule
	for rows.Next() {
		rule, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []*NotificationRule{}
	}
	return rules, nil
}

func (r *postgresRepository) DeleteRule(ctx context.Context, orgID, projectID, ruleID uuid.UUID) error {
	conn := r.txManager.Conn(ctx)
	const query = `
		DELETE FROM notification_rules
		WHERE organization_id = $1 AND project_id = $2 AND id = $3
	`
	tag, err := conn.Exec(ctx, query, orgID, projectID, ruleID)
	if err != nil {
		return fmt.Errorf("delete notification rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return apperror.NotFound("notification rule")
	}
	return nil
}

func (r *postgresRepository) CreateNotificationsBatch(ctx context.Context, items []*InAppNotification) error {
	if len(items) == 0 {
		return nil
	}

	conn := r.txManager.Conn(ctx)
	const query = `
		INSERT INTO notifications (
			id, organization_id, recipient_user_id, event_type, severity,
			title, message, link_url, metadata, read_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (id) DO NOTHING
	`
	for _, n := range items {
		metaBytes, err := json.Marshal(n.Metadata)
		if err != nil {
			return fmt.Errorf("marshal notification metadata: %w", err)
		}
		if _, err := conn.Exec(ctx, query,
			n.ID,
			n.OrganizationID,
			n.RecipientUserID,
			n.EventType,
			string(n.Severity),
			n.Title,
			n.Message,
			n.LinkURL,
			metaBytes,
			n.ReadAt,
			n.CreatedAt,
		); err != nil {
			return fmt.Errorf("insert in-app notification: %w", err)
		}
	}
	return nil
}

func (r *postgresRepository) ListUserNotifications(
	ctx context.Context,
	orgID, userID uuid.UUID,
	unreadOnly bool,
	limit int,
) ([]*InAppNotification, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	conn := r.txManager.Conn(ctx)
	const query = `
		SELECT id, organization_id, recipient_user_id, event_type, severity,
		       title, message, COALESCE(link_url, ''), metadata, read_at, created_at
		FROM notifications
		WHERE organization_id = $1
		  AND recipient_user_id = $2
		  AND ($3 = false OR read_at IS NULL)
		ORDER BY created_at DESC
		LIMIT $4
	`
	rows, err := conn.Query(ctx, query, orgID, userID, unreadOnly, limit)
	if err != nil {
		return nil, fmt.Errorf("list user notifications: %w", err)
	}
	defer rows.Close()

	var items []*InAppNotification
	for rows.Next() {
		item, err := scanNotification(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if items == nil {
		items = []*InAppNotification{}
	}
	return items, nil
}

func (r *postgresRepository) CountUnreadUserNotifications(ctx context.Context, orgID, userID uuid.UUID) (int, error) {
	conn := r.txManager.Conn(ctx)
	const query = `
		SELECT COUNT(*)::int
		FROM notifications
		WHERE organization_id = $1 AND recipient_user_id = $2 AND read_at IS NULL
	`
	var count int
	if err := conn.QueryRow(ctx, query, orgID, userID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count unread notifications: %w", err)
	}
	return count, nil
}

func (r *postgresRepository) MarkNotificationRead(
	ctx context.Context,
	orgID, userID, notificationID uuid.UUID,
	readAt time.Time,
) (*InAppNotification, error) {
	conn := r.txManager.Conn(ctx)
	const query = `
		UPDATE notifications
		SET read_at = COALESCE(read_at, $4)
		WHERE organization_id = $1 AND recipient_user_id = $2 AND id = $3
		RETURNING id, organization_id, recipient_user_id, event_type, severity,
		          title, message, COALESCE(link_url, ''), metadata, read_at, created_at
	`
	n, err := scanNotification(conn.QueryRow(ctx, query, orgID, userID, notificationID, readAt.UTC()))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apperror.NotFound("notification")
		}
		return nil, err
	}
	return n, nil
}

func (r *postgresRepository) MarkAllNotificationsRead(
	ctx context.Context,
	orgID, userID uuid.UUID,
	readAt time.Time,
) (int, error) {
	conn := r.txManager.Conn(ctx)
	const query = `
		UPDATE notifications
		SET read_at = $3
		WHERE organization_id = $1 AND recipient_user_id = $2 AND read_at IS NULL
	`
	tag, err := conn.Exec(ctx, query, orgID, userID, readAt.UTC())
	if err != nil {
		return 0, fmt.Errorf("mark all notifications read: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func scanOutboxEvent(row pgx.Row) (*OutboxEvent, error) {
	var ev OutboxEvent
	var payloadBytes []byte
	var rawStatus string

	if err := row.Scan(
		&ev.ID,
		&ev.OrganizationID,
		&ev.ProjectID,
		&ev.EnvironmentID,
		&ev.EventType,
		&payloadBytes,
		&rawStatus,
		&ev.Attempts,
		&ev.MaxAttempts,
		&ev.LastError,
		&ev.NextAttemptAt,
		&ev.ProcessedAt,
		&ev.CreatedAt,
	); err != nil {
		return nil, fmt.Errorf("scan outbox event: %w", err)
	}
	ev.Status = OutboxStatus(rawStatus)
	ev.Payload = map[string]any{}
	if len(payloadBytes) > 0 {
		if err := json.Unmarshal(payloadBytes, &ev.Payload); err != nil {
			return nil, fmt.Errorf("unmarshal outbox payload: %w", err)
		}
	}
	return &ev, nil
}

func scanRule(row pgx.Row) (*NotificationRule, error) {
	var rule NotificationRule
	var rawChannels []string
	var rawSecret []byte

	if err := row.Scan(
		&rule.ID,
		&rule.OrganizationID,
		&rule.ProjectID,
		&rule.Name,
		&rule.EventTypes,
		&rule.EnvironmentID,
		&rawChannels,
		&rule.TargetTeamIDs,
		&rule.WebhookURL,
		&rawSecret,
		&rule.IsEnabled,
		&rule.CreatedAt,
		&rule.UpdatedAt,
	); err != nil {
		return nil, err
	}

	rule.Channels = make([]ChannelType, 0, len(rawChannels))
	for _, ch := range rawChannels {
		rule.Channels = append(rule.Channels, ChannelType(ch))
	}
	if rule.TargetTeamIDs == nil {
		rule.TargetTeamIDs = []uuid.UUID{}
	}
	if rule.EventTypes == nil {
		rule.EventTypes = []string{}
	}
	rule.WebhookSecretEncrypted = rawSecret
	rule.HasWebhookSecret = len(rawSecret) > 0
	return &rule, nil
}

func scanNotification(row pgx.Row) (*InAppNotification, error) {
	var n InAppNotification
	var rawSeverity string
	var metaBytes []byte

	if err := row.Scan(
		&n.ID,
		&n.OrganizationID,
		&n.RecipientUserID,
		&n.EventType,
		&rawSeverity,
		&n.Title,
		&n.Message,
		&n.LinkURL,
		&metaBytes,
		&n.ReadAt,
		&n.CreatedAt,
	); err != nil {
		return nil, err
	}

	n.Severity = Severity(rawSeverity)
	n.Metadata = map[string]any{}
	if len(metaBytes) > 0 {
		if err := json.Unmarshal(metaBytes, &n.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal notification metadata: %w", err)
		}
	}
	return &n, nil
}
