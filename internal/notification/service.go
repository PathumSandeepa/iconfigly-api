package notification

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/access"
	"github.com/PathumSandeepa/iconfigly-api/internal/audit"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/apperror"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/crypto"
	"github.com/PathumSandeepa/iconfigly-api/internal/team"
	"github.com/PathumSandeepa/iconfigly-api/internal/user"
	"github.com/google/uuid"
)

type Service struct {
	repo        Repository
	txManager   *database.TxManager
	authorizer  *access.Authorizer
	teamRepo    team.TeamRepository
	userRepo    user.UserRepository
	auditSvc    *audit.Service
	cipher      *crypto.EnvelopeCipher
	emailSender EmailSender
	webhook     WebhookDispatcher
	logger      *slog.Logger
}

func NewService(
	repo Repository,
	txManager *database.TxManager,
	authorizer *access.Authorizer,
	teamRepo team.TeamRepository,
	userRepo user.UserRepository,
	auditSvc *audit.Service,
	cipher *crypto.EnvelopeCipher,
	emailSender EmailSender,
	webhook WebhookDispatcher,
	logger *slog.Logger,
) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		repo:        repo,
		txManager:   txManager,
		authorizer:  authorizer,
		teamRepo:    teamRepo,
		userRepo:    userRepo,
		auditSvc:    auditSvc,
		cipher:      cipher,
		emailSender: emailSender,
		webhook:     webhook,
		logger:      logger,
	}
}

func (s *Service) ListRules(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
) ([]*NotificationRule, error) {
	scope := access.NewProjectScope(actor.OrganizationID, projectID)
	if err := s.authorizer.Require(ctx, actor, access.VerbCatalogRead, scope); err != nil {
		return nil, err
	}
	return s.repo.ListRulesByProject(ctx, actor.OrganizationID, projectID)
}

func (s *Service) CreateRule(
	ctx context.Context,
	actor access.Actor,
	projectID uuid.UUID,
	cmd CreateRuleCmd,
) (*NotificationRule, error) {
	scope := access.NewProjectScope(actor.OrganizationID, projectID)
	if cmd.EnvironmentID != nil {
		scope = access.NewEnvironmentScope(actor.OrganizationID, projectID, *cmd.EnvironmentID)
	}
	if err := s.authorizer.Require(ctx, actor, access.VerbAccessManage, scope); err != nil {
		return nil, err
	}

	var encryptedSecret []byte
	trimmedSecret := strings.TrimSpace(cmd.WebhookSecret)
	if trimmedSecret != "" {
		if s.cipher == nil {
			return nil, apperror.Internal(fmt.Errorf("envelope cipher not configured"))
		}
		var err error
		encryptedSecret, err = s.cipher.Encrypt([]byte(trimmedSecret))
		if err != nil {
			return nil, apperror.Internal(fmt.Errorf("encrypt webhook secret: %w", err))
		}
	}

	rule, err := NewNotificationRule(actor.OrganizationID, projectID, cmd, encryptedSecret)
	if err != nil {
		return nil, err
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.CreateRule(txCtx, rule); err != nil {
			return err
		}
		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				ActorType:      audit.ActorTypeUser,
				Action:         "notification_rule.created",
				TargetType:     audit.TargetTypeProject,
				TargetID:       projectID,
				EnvironmentID:  rule.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"rule_id":     rule.ID.String(),
					"name":        rule.Name,
					"event_types": rule.EventTypes,
					"channels":    rule.Channels,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rule, nil
}

func (s *Service) DeleteRule(
	ctx context.Context,
	actor access.Actor,
	projectID, ruleID uuid.UUID,
) error {
	scope := access.NewProjectScope(actor.OrganizationID, projectID)
	if err := s.authorizer.Require(ctx, actor, access.VerbAccessManage, scope); err != nil {
		return err
	}

	rule, err := s.repo.GetRuleByID(ctx, actor.OrganizationID, projectID, ruleID)
	if err != nil {
		return err
	}

	return s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.DeleteRule(txCtx, actor.OrganizationID, projectID, ruleID); err != nil {
			return err
		}
		if s.auditSvc != nil {
			if _, err := s.auditSvc.Record(txCtx, audit.RecordCmd{
				OrganizationID: actor.OrganizationID,
				ActorUserID:    &actor.UserID,
				ActorType:      audit.ActorTypeUser,
				Action:         "notification_rule.deleted",
				TargetType:     audit.TargetTypeProject,
				TargetID:       projectID,
				EnvironmentID:  rule.EnvironmentID,
				IPAddress:      actor.ClientIP,
				Metadata: map[string]any{
					"rule_id": ruleID.String(),
					"name":    rule.Name,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) ListInbox(
	ctx context.Context,
	actor access.Actor,
	unreadOnly bool,
	limit int,
) (*InboxResponse, error) {
	items, err := s.repo.ListUserNotifications(ctx, actor.OrganizationID, actor.UserID, unreadOnly, limit)
	if err != nil {
		return nil, err
	}
	unreadCount, err := s.repo.CountUnreadUserNotifications(ctx, actor.OrganizationID, actor.UserID)
	if err != nil {
		return nil, err
	}
	return &InboxResponse{
		Items:       items,
		UnreadCount: unreadCount,
	}, nil
}

func (s *Service) MarkRead(
	ctx context.Context,
	actor access.Actor,
	notificationID uuid.UUID,
) (*InAppNotification, error) {
	return s.repo.MarkNotificationRead(ctx, actor.OrganizationID, actor.UserID, notificationID, time.Now().UTC().Truncate(time.Microsecond))
}

func (s *Service) MarkAllRead(ctx context.Context, actor access.Actor) (int, error) {
	return s.repo.MarkAllNotificationsRead(ctx, actor.OrganizationID, actor.UserID, time.Now().UTC().Truncate(time.Microsecond))
}

// ProcessPendingOutboxBatch claims a batch of due outbox events and delivers them across configured channels.
func (s *Service) ProcessPendingOutboxBatch(ctx context.Context, now time.Time, limit int) (int, error) {
	events, err := s.repo.ClaimPendingBatch(ctx, now, limit)
	if err != nil {
		return 0, err
	}

	processed := 0
	for _, ev := range events {
		if err := s.deliverEvent(ctx, ev, now); err != nil {
			nextAttempt := ev.Attempts + 1
			if nextAttempt >= ev.MaxAttempts {
				if dlErr := s.repo.MarkDeadLetter(ctx, ev.ID, nextAttempt, time.Now().UTC().Truncate(time.Microsecond), err.Error()); dlErr != nil {
					return processed, dlErr
				}
			} else {
				backoff := ComputeBackoff(ev.Attempts)
				nextAt := now.UTC().Add(backoff)
				if retryErr := s.repo.ScheduleRetry(ctx, ev.ID, nextAttempt, nextAt, err.Error()); retryErr != nil {
					return processed, retryErr
				}
			}
			s.logger.Warn("outbox delivery failed",
				slog.String("event_id", ev.ID.String()),
				slog.String("event_type", ev.EventType),
				slog.Int("attempt", nextAttempt),
				slog.Int("max_attempts", ev.MaxAttempts),
				slog.String("error", err.Error()),
			)
		} else {
			if err := s.repo.MarkDelivered(ctx, ev.ID, time.Now().UTC().Truncate(time.Microsecond)); err != nil {
				return processed, err
			}
		}
		processed++
	}

	return processed, nil
}

type resolvedRecipients struct {
	userIDs []uuid.UUID
	emails  []string
}

type renderedEventSummary struct {
	Severity          Severity
	Title             string
	Message           string
	LinkURL           string
	RiskLevel         string
	RiskScore         int
	AffectedTeamIDs   []uuid.UUID
	AffectedTeamNames []string
}

func (s *Service) deliverEvent(ctx context.Context, ev *OutboxEvent, _ time.Time) error {
	rules, err := s.repo.ListMatchingRules(ctx, ev.OrganizationID, ev.ProjectID, ev.EnvironmentID, ev.EventType)
	if err != nil {
		return fmt.Errorf("load matching rules: %w", err)
	}

	summary := summarizeEvent(ev)
	recipients, err := s.resolveRecipients(ctx, ev, summary.AffectedTeamIDs, rules)
	if err != nil {
		return fmt.Errorf("resolve recipients: %w", err)
	}

	sendEmail := len(summary.AffectedTeamIDs) > 0 || isRequesterEmailEvent(ev.EventType)
	sendInApp := true
	for _, rule := range rules {
		for _, ch := range rule.Channels {
			if ch == ChannelEmail {
				sendEmail = true
			}
			if ch == ChannelInApp {
				sendInApp = true
			}
		}
	}

	if sendInApp && len(recipients.userIDs) > 0 {
		items := make([]*InAppNotification, 0, len(recipients.userIDs))
		for _, uid := range recipients.userIDs {
			n, err := NewInAppNotification(
				ev.OrganizationID,
				uid,
				ev.EventType,
				summary.Severity,
				summary.Title,
				summary.Message,
				summary.LinkURL,
				ev.Payload,
			)
			if err != nil {
				return err
			}
			// Deterministic ID ensures idempotency across outbox retry attempts.
			n.ID = uuid.NewSHA1(ev.ID, uid[:])
			items = append(items, n)
		}
		if err := s.repo.CreateNotificationsBatch(ctx, items); err != nil {
			return err
		}
	}

	if sendEmail && s.emailSender != nil && len(recipients.emails) > 0 {
		msg := ComposeEventEmail(ev, recipients.emails, summary)
		if err := s.emailSender.Send(ctx, msg); err != nil {
			return err
		}
	}

	for _, rule := range rules {
		if !ruleHasChannel(rule, ChannelWebhook) {
			continue
		}
		if s.webhook == nil {
			return fmt.Errorf("webhook dispatcher not configured for rule %s", rule.Name)
		}

		var plainSecret []byte
		if len(rule.WebhookSecretEncrypted) > 0 {
			if s.cipher == nil {
				return fmt.Errorf("envelope cipher not configured to decrypt webhook secret")
			}
			plainSecret, err = s.cipher.Decrypt(rule.WebhookSecretEncrypted)
			if err != nil {
				return fmt.Errorf("decrypt webhook secret for rule %s: %w", rule.Name, err)
			}
		}

		deliveryID := uuid.Must(uuid.NewV7())
		if err := s.webhook.Dispatch(ctx, rule.WebhookURL, plainSecret, ev, deliveryID); err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) resolveRecipients(
	ctx context.Context,
	ev *OutboxEvent,
	affectedTeamIDs []uuid.UUID,
	rules []*NotificationRule,
) (resolvedRecipients, error) {
	teamSet := make(map[uuid.UUID]struct{})
	var orderedTeamIDs []uuid.UUID
	addTeam := func(tid uuid.UUID) {
		if tid == uuid.Nil {
			return
		}
		if _, exists := teamSet[tid]; !exists {
			teamSet[tid] = struct{}{}
			orderedTeamIDs = append(orderedTeamIDs, tid)
		}
	}

	for _, tid := range affectedTeamIDs {
		addTeam(tid)
	}
	for _, rule := range rules {
		for _, tid := range rule.TargetTeamIDs {
			addTeam(tid)
		}
	}

	userSet := make(map[uuid.UUID]struct{})
	emailSet := make(map[string]struct{})
	var res resolvedRecipients

	addRecipient := func(uid uuid.UUID, email string) {
		if uid != uuid.Nil {
			if _, ok := userSet[uid]; !ok {
				userSet[uid] = struct{}{}
				res.userIDs = append(res.userIDs, uid)
			}
		}
		trimmedEmail := strings.TrimSpace(email)
		if trimmedEmail != "" {
			if _, ok := emailSet[trimmedEmail]; !ok {
				emailSet[trimmedEmail] = struct{}{}
				res.emails = append(res.emails, trimmedEmail)
			}
		}
	}

	if s.teamRepo != nil {
		for _, tid := range orderedTeamIDs {
			members, err := s.teamRepo.ListMembers(ctx, tid)
			if err != nil {
				if apperror.HasCode(err, apperror.CodeNotFound) {
					continue
				}
				return res, err
			}
			for _, m := range members {
				addRecipient(m.UserID, m.UserEmail)
			}
		}
	}

	if s.userRepo != nil {
		for _, key := range []string{"requester_user_id", "requested_by"} {
			if uidStr, ok := ev.Payload[key].(string); ok {
				if uid, err := uuid.Parse(uidStr); err == nil && uid != uuid.Nil {
					// Notify the requester directly for outcome/expiry events or when actor differs.
					actorStr, _ := ev.Payload["actor_user_id"].(string)
					if uid.String() != actorStr || isRequesterEmailEvent(ev.EventType) {
						u, err := s.userRepo.GetByID(ctx, ev.OrganizationID, uid)
						if err == nil && u != nil {
							addRecipient(u.ID, u.Email.String())
						}
					}
				}
			}
		}
	}

	return res, nil
}

type payloadImpactSnapshot struct {
	RiskLevel     string `json:"risk_level"`
	RiskScore     int    `json:"risk_score"`
	AffectedTeams []struct {
		TeamID   string `json:"team_id"`
		TeamName string `json:"team_name"`
	} `json:"affected_teams"`
}

func summarizeEvent(ev *OutboxEvent) renderedEventSummary {
	res := renderedEventSummary{
		Severity: SeverityInfo,
		Title:    fmt.Sprintf("Event: %s", ev.EventType),
		Message:  fmt.Sprintf("Governance event %s occurred.", ev.EventType),
	}

	if title, ok := ev.Payload["title"].(string); ok && strings.TrimSpace(title) != "" {
		switch ev.EventType {
		case EventChangeRequested, EventChangeSubmitted:
			res.Title = fmt.Sprintf("Change Submitted: %s", title)
			res.Message = fmt.Sprintf("Change request %q was submitted for approval.", title)
		case EventChangeApproved:
			res.Title = fmt.Sprintf("Change Approved: %s", title)
			res.Message = fmt.Sprintf("Change request %q reached required approvals and is ready to apply.", title)
		case EventChangeRejected:
			res.Severity = SeverityWarning
			res.Title = fmt.Sprintf("Change Rejected: %s", title)
			res.Message = fmt.Sprintf("Change request %q was rejected.", title)
		case EventChangeApplied:
			res.Title = fmt.Sprintf("Change Applied: %s", title)
			res.Message = fmt.Sprintf("Change request %q has been applied.", title)
		case EventChangeRolledBack:
			res.Severity = SeverityWarning
			res.Title = fmt.Sprintf("Change Rolled Back: %s", title)
			res.Message = fmt.Sprintf("Change request %q was rolled back.", title)
		case EventChangeCancelled:
			res.Title = fmt.Sprintf("Change Cancelled: %s", title)
			res.Message = fmt.Sprintf("Change request %q was cancelled.", title)
		}
	}

	switch ev.EventType {
	case EventAccessRequested:
		role, _ := ev.Payload["requested_role"].(string)
		res.Severity = SeverityWarning
		res.Title = fmt.Sprintf("Temporary Access Requested (%s)", role)
		res.Message = fmt.Sprintf("A user requested temporary %s privileges.", role)
	case EventAccessGranted, EventAccessApproved:
		role, _ := ev.Payload["requested_role"].(string)
		res.Title = fmt.Sprintf("Temporary Access Granted (%s)", role)
		res.Message = fmt.Sprintf("Your temporary %s access lease is now active.", role)
	case EventAccessRejected:
		res.Severity = SeverityWarning
		res.Title = "Temporary Access Rejected"
		res.Message = "A temporary access request was rejected."
	case EventAccessRevoked:
		res.Severity = SeverityWarning
		res.Title = "Temporary Access Revoked"
		res.Message = "An active temporary access lease was revoked immediately."
	case EventAccessExpired:
		res.Title = "Temporary Access Expired"
		res.Message = "A temporary access lease expired and its role binding was removed."
	case EventAccessBreakGlass:
		ticket, _ := ev.Payload["incident_ticket_id"].(string)
		role, _ := ev.Payload["requested_role"].(string)
		res.Severity = SeverityCritical
		if ticket != "" {
			res.Title = fmt.Sprintf("CRITICAL: Break-Glass Access Activated (%s)", ticket)
			res.Message = fmt.Sprintf("Emergency break-glass %s access was activated for incident %s and requires post-incident review.", role, ticket)
		} else {
			res.Title = "CRITICAL: Break-Glass Access Activated"
			res.Message = "Emergency break-glass access was activated and requires post-incident review."
		}
	case EventTelemetryDriftDetect:
		svcSlug, _ := ev.Payload["service_slug"].(string)
		envSlug, _ := ev.Payload["environment_slug"].(string)
		res.Severity = SeverityWarning
		if isProd, ok := ev.Payload["is_production"].(bool); ok && isProd {
			res.Severity = SeverityCritical
		}
		res.Title = fmt.Sprintf("Rollout Stalled & Drift Detected (%s)", svcSlug)
		res.Message = fmt.Sprintf("Service %s in %s has drifted instances blocking rollout completion.", svcSlug, envSlug)
	case EventRolloutCompleted:
		svcSlug, _ := ev.Payload["service_slug"].(string)
		if svcSlug == "" {
			svcSlug, _ = ev.Payload["service_id"].(string)
		}
		res.Title = fmt.Sprintf("Rollout Completed (%s)", svcSlug)
		res.Message = fmt.Sprintf("All active instances for %s have converged to the expected runtime bundle.", svcSlug)
	}

	if rawSev, ok := ev.Payload["severity"].(string); ok && rawSev != "" {
		switch strings.ToUpper(rawSev) {
		case "CRITICAL":
			res.Severity = SeverityCritical
		case "WARNING":
			if res.Severity == SeverityInfo {
				res.Severity = SeverityWarning
			}
		}
	}

	if rawRisk, ok := ev.Payload["risk_level"].(string); ok && rawRisk != "" {
		res.RiskLevel = rawRisk
		switch strings.ToUpper(rawRisk) {
		case "CRITICAL":
			res.Severity = SeverityCritical
		case "HIGH":
			if res.Severity == SeverityInfo {
				res.Severity = SeverityWarning
			}
		}
	}
	if score, ok := ev.Payload["risk_score"].(float64); ok {
		res.RiskScore = int(score)
	} else if score, ok := ev.Payload["risk_score"].(int); ok {
		res.RiskScore = score
	}

	if snapRaw, ok := ev.Payload["impact_snapshot"]; ok && snapRaw != nil {
		if b, err := json.Marshal(snapRaw); err == nil {
			var snap payloadImpactSnapshot
			if err := json.Unmarshal(b, &snap); err == nil {
				if snap.RiskLevel != "" {
					res.RiskLevel = snap.RiskLevel
				}
				if snap.RiskScore > 0 {
					res.RiskScore = snap.RiskScore
				}
				for _, t := range snap.AffectedTeams {
					if tid, err := uuid.Parse(t.TeamID); err == nil && tid != uuid.Nil {
						res.AffectedTeamIDs = append(res.AffectedTeamIDs, tid)
					}
					if strings.TrimSpace(t.TeamName) != "" {
						res.AffectedTeamNames = append(res.AffectedTeamNames, t.TeamName)
					}
				}
			}
		}
	}

	if ev.ProjectID != nil {
		if crID, ok := ev.Payload["change_request_id"].(string); ok && crID != "" {
			res.LinkURL = fmt.Sprintf("/projects/%s/changes/%s", ev.ProjectID.String(), crID)
		} else if _, ok := ev.Payload["access_request_id"].(string); ok {
			res.LinkURL = fmt.Sprintf("/projects/%s/access", ev.ProjectID.String())
		}
	}

	return res
}

func isRequesterEmailEvent(eventType string) bool {
	switch eventType {
	case EventChangeApproved, EventChangeRejected, EventChangeApplied, EventChangeRolledBack,
		EventAccessGranted, EventAccessApproved, EventAccessRejected, EventAccessRevoked, EventAccessExpired, EventAccessBreakGlass,
		EventTelemetryDriftDetect, EventRolloutCompleted:
		return true
	default:
		return false
	}
}

func ruleHasChannel(rule *NotificationRule, ch ChannelType) bool {
	for _, c := range rule.Channels {
		if c == ch {
			return true
		}
	}
	return false
}
