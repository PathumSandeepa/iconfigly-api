package notification

import (
	"net/url"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/google/uuid"
)

type ChannelType string

const (
	ChannelInApp   ChannelType = "IN_APP"
	ChannelEmail   ChannelType = "EMAIL"
	ChannelWebhook ChannelType = "WEBHOOK"
)

func IsValidChannel(ch ChannelType) bool {
	return ch == ChannelInApp || ch == ChannelEmail || ch == ChannelWebhook
}

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityWarning  Severity = "WARNING"
	SeverityCritical Severity = "CRITICAL"
)

func IsValidSeverity(sev Severity) bool {
	return sev == SeverityInfo || sev == SeverityWarning || sev == SeverityCritical
}

type OutboxStatus string

const (
	OutboxPending    OutboxStatus = "PENDING"
	OutboxProcessing OutboxStatus = "PROCESSING"
	OutboxDelivered  OutboxStatus = "DELIVERED"
	OutboxDeadLetter OutboxStatus = "DEAD_LETTER"
)

const (
	EventChangeRequested  = "change.requested"
	EventChangeSubmitted  = "change.submitted"
	EventChangeApproved   = "change.approved"
	EventChangeRejected   = "change.rejected"
	EventChangeApplied    = "change.applied"
	EventChangeRolledBack = "change.rolled_back"
	EventChangeCancelled  = "change.cancelled"

	EventAccessRequested = "access.requested"
	EventAccessGranted   = "access.granted"
	EventAccessApproved  = "access.approved"
	EventAccessRejected  = "access.rejected"
	EventAccessRevoked    = "access.revoked"
	EventAccessExpired    = "access.expired"
	EventAccessBreakGlass = "access.break_glass"

	EventRolloutCompleted     = "rollout.completed"
	EventTelemetryDriftDetect = "telemetry.drift_detected"
)

const DefaultMaxAttempts = 5

type OutboxEvent struct {
	ID             uuid.UUID      `json:"id"`
	OrganizationID uuid.UUID      `json:"organization_id"`
	ProjectID      *uuid.UUID     `json:"project_id,omitempty"`
	EnvironmentID  *uuid.UUID     `json:"environment_id,omitempty"`
	EventType      string         `json:"event_type"`
	Payload        map[string]any `json:"payload"`
	Status         OutboxStatus   `json:"status"`
	Attempts       int            `json:"attempts"`
	MaxAttempts    int            `json:"max_attempts"`
	LastError      string         `json:"last_error,omitempty"`
	NextAttemptAt  time.Time      `json:"next_attempt_at"`
	ProcessedAt    *time.Time     `json:"processed_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

func NewOutboxEvent(
	orgID uuid.UUID,
	projectID *uuid.UUID,
	envID *uuid.UUID,
	eventType string,
	payload map[string]any,
) (*OutboxEvent, error) {
	if orgID == uuid.Nil {
		return nil, apperror.Validation("invalid organization id", map[string]string{
			"organization_id": "must be a valid UUID",
		})
	}
	trimmedType := strings.TrimSpace(eventType)
	if trimmedType == "" || len(trimmedType) > 120 {
		return nil, apperror.Validation("invalid event type", map[string]string{
			"event_type": "must be between 1 and 120 characters",
		})
	}
	if payload == nil {
		payload = map[string]any{}
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return &OutboxEvent{
		ID:             uuid.Must(uuid.NewV7()),
		OrganizationID: orgID,
		ProjectID:      projectID,
		EnvironmentID:  envID,
		EventType:      trimmedType,
		Payload:        payload,
		Status:         OutboxPending,
		Attempts:       0,
		MaxAttempts:    DefaultMaxAttempts,
		NextAttemptAt:  now,
		CreatedAt:      now,
	}, nil
}

type NotificationRule struct {
	ID                     uuid.UUID     `json:"id"`
	OrganizationID         uuid.UUID     `json:"organization_id"`
	ProjectID              uuid.UUID     `json:"project_id"`
	Name                   string        `json:"name"`
	EventTypes             []string      `json:"event_types"`
	EnvironmentID          *uuid.UUID    `json:"environment_id,omitempty"`
	Channels               []ChannelType `json:"channels"`
	TargetTeamIDs          []uuid.UUID   `json:"target_team_ids"`
	WebhookURL             string        `json:"webhook_url,omitempty"`
	WebhookSecretEncrypted []byte        `json:"-"`
	HasWebhookSecret       bool          `json:"has_webhook_secret"`
	IsEnabled              bool          `json:"is_enabled"`
	CreatedAt              time.Time     `json:"created_at"`
	UpdatedAt              time.Time     `json:"updated_at"`
}

type CreateRuleCmd struct {
	Name          string        `json:"name"`
	EventTypes    []string      `json:"event_types"`
	EnvironmentID *uuid.UUID    `json:"environment_id,omitempty"`
	Channels      []ChannelType `json:"channels"`
	TargetTeamIDs []uuid.UUID   `json:"target_team_ids"`
	WebhookURL    string        `json:"webhook_url"`
	WebhookSecret string        `json:"webhook_secret"`
	IsEnabled     *bool         `json:"is_enabled,omitempty"`
}

func NewNotificationRule(
	orgID, projectID uuid.UUID,
	cmd CreateRuleCmd,
	encryptedSecret []byte,
) (*NotificationRule, error) {
	if orgID == uuid.Nil || projectID == uuid.Nil {
		return nil, apperror.Validation("invalid organization or project id", map[string]string{
			"project_id": "must be a valid UUID",
		})
	}

	name := strings.TrimSpace(cmd.Name)
	if len(name) < 2 || len(name) > 100 {
		return nil, apperror.Validation("invalid rule name", map[string]string{
			"name": "must be between 2 and 100 characters",
		})
	}

	eventTypes := dedupeStrings(cmd.EventTypes)
	if len(eventTypes) == 0 {
		return nil, apperror.Validation("event_types is required", map[string]string{
			"event_types": "must include at least one event type",
		})
	}

	channels := make([]ChannelType, 0, len(cmd.Channels))
	seenChannels := make(map[ChannelType]struct{}, len(cmd.Channels))
	hasWebhook := false
	for _, ch := range cmd.Channels {
		normalized := ChannelType(strings.ToUpper(strings.TrimSpace(string(ch))))
		if !IsValidChannel(normalized) {
			return nil, apperror.Validation("invalid notification channel", map[string]string{
				"channels": "each channel must be IN_APP, EMAIL, or WEBHOOK",
			})
		}
		if _, exists := seenChannels[normalized]; !exists {
			seenChannels[normalized] = struct{}{}
			channels = append(channels, normalized)
		}
		if normalized == ChannelWebhook {
			hasWebhook = true
		}
	}
	if len(channels) == 0 {
		return nil, apperror.Validation("channels is required", map[string]string{
			"channels": "must include at least one channel",
		})
	}

	webhookURL := strings.TrimSpace(cmd.WebhookURL)
	if hasWebhook {
		parsed, err := url.ParseRequestURI(webhookURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, apperror.Validation("invalid webhook_url", map[string]string{
				"webhook_url": "must be a valid http or https URL when WEBHOOK channel is enabled",
			})
		}
	}

	teamIDs := dedupeUUIDs(cmd.TargetTeamIDs)
	isEnabled := true
	if cmd.IsEnabled != nil {
		isEnabled = *cmd.IsEnabled
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	return &NotificationRule{
		ID:                     uuid.Must(uuid.NewV7()),
		OrganizationID:         orgID,
		ProjectID:              projectID,
		Name:                   name,
		EventTypes:             eventTypes,
		EnvironmentID:          cmd.EnvironmentID,
		Channels:               channels,
		TargetTeamIDs:          teamIDs,
		WebhookURL:             webhookURL,
		WebhookSecretEncrypted: encryptedSecret,
		HasWebhookSecret:       len(encryptedSecret) > 0,
		IsEnabled:              isEnabled,
		CreatedAt:              now,
		UpdatedAt:              now,
	}, nil
}

type InAppNotification struct {
	ID              uuid.UUID      `json:"id"`
	OrganizationID  uuid.UUID      `json:"organization_id"`
	RecipientUserID uuid.UUID      `json:"recipient_user_id"`
	EventType       string         `json:"event_type"`
	Severity        Severity       `json:"severity"`
	Title           string         `json:"title"`
	Message         string         `json:"message"`
	LinkURL         string         `json:"link_url,omitempty"`
	Metadata        map[string]any `json:"metadata"`
	ReadAt          *time.Time     `json:"read_at,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
}

func NewInAppNotification(
	orgID, recipientUserID uuid.UUID,
	eventType string,
	severity Severity,
	title, message, linkURL string,
	metadata map[string]any,
) (*InAppNotification, error) {
	if orgID == uuid.Nil || recipientUserID == uuid.Nil {
		return nil, apperror.Validation("invalid recipient or organization id", map[string]string{
			"recipient_user_id": "must be a valid UUID",
		})
	}
	if !IsValidSeverity(severity) {
		severity = SeverityInfo
	}
	trimmedTitle := strings.TrimSpace(title)
	trimmedMsg := strings.TrimSpace(message)
	if trimmedTitle == "" || trimmedMsg == "" {
		return nil, apperror.Validation("title and message are required", map[string]string{
			"title": "must not be empty",
		})
	}
	if metadata == nil {
		metadata = map[string]any{}
	}

	return &InAppNotification{
		ID:              uuid.Must(uuid.NewV7()),
		OrganizationID:  orgID,
		RecipientUserID: recipientUserID,
		EventType:       strings.TrimSpace(eventType),
		Severity:        severity,
		Title:           trimmedTitle,
		Message:         trimmedMsg,
		LinkURL:         strings.TrimSpace(linkURL),
		Metadata:        metadata,
		CreatedAt:       time.Now().UTC().Truncate(time.Microsecond),
	}, nil
}

type InboxResponse struct {
	Items       []*InAppNotification `json:"items"`
	UnreadCount int                  `json:"unread_count"`
}

type EmailMessage struct {
	To       []string
	Subject  string
	TextBody string
	HTMLBody string
}

func dedupeStrings(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func dedupeUUIDs(items []uuid.UUID) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(items))
	seen := make(map[uuid.UUID]struct{}, len(items))
	for _, id := range items {
		if id == uuid.Nil {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}
