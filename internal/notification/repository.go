package notification

import (
	"context"
	"time"

	"github.com/google/uuid"
)

type Repository interface {
	EnqueueOutbox(ctx context.Context, ev *OutboxEvent) error
	ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]*OutboxEvent, error)
	MarkDelivered(ctx context.Context, eventID uuid.UUID, processedAt time.Time) error
	ScheduleRetry(ctx context.Context, eventID uuid.UUID, attempts int, nextAttemptAt time.Time, lastError string) error
	MarkDeadLetter(ctx context.Context, eventID uuid.UUID, attempts int, processedAt time.Time, lastError string) error

	CreateRule(ctx context.Context, rule *NotificationRule) error
	GetRuleByID(ctx context.Context, orgID, projectID, ruleID uuid.UUID) (*NotificationRule, error)
	ListRulesByProject(ctx context.Context, orgID, projectID uuid.UUID) ([]*NotificationRule, error)
	ListMatchingRules(ctx context.Context, orgID uuid.UUID, projectID, envID *uuid.UUID, eventType string) ([]*NotificationRule, error)
	DeleteRule(ctx context.Context, orgID, projectID, ruleID uuid.UUID) error

	CreateNotificationsBatch(ctx context.Context, items []*InAppNotification) error
	ListUserNotifications(ctx context.Context, orgID, userID uuid.UUID, unreadOnly bool, limit int) ([]*InAppNotification, error)
	CountUnreadUserNotifications(ctx context.Context, orgID, userID uuid.UUID) (int, error)
	MarkNotificationRead(ctx context.Context, orgID, userID, notificationID uuid.UUID, readAt time.Time) (*InAppNotification, error)
	MarkAllNotificationsRead(ctx context.Context, orgID, userID uuid.UUID, readAt time.Time) (int, error)
}
