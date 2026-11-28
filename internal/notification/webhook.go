package notification

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	HeaderWebhookEvent     = "X-Iconfigly-Event"
	HeaderWebhookDelivery  = "X-Iconfigly-Delivery"
	HeaderWebhookTimestamp = "X-Iconfigly-Timestamp"
	HeaderWebhookSignature = "X-Iconfigly-Signature-256"

	DefaultWebhookTimeout = 5 * time.Second
)

type WebhookDispatcher interface {
	Dispatch(ctx context.Context, webhookURL string, secret []byte, ev *OutboxEvent, deliveryID uuid.UUID) error
}

type HTTPWebhookDispatcher struct {
	client *http.Client
	nowFn  func() time.Time
}

func NewHTTPWebhookDispatcher(timeout time.Duration) *HTTPWebhookDispatcher {
	if timeout <= 0 {
		timeout = DefaultWebhookTimeout
	}
	return &HTTPWebhookDispatcher{
		client: &http.Client{Timeout: timeout},
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

type webhookEnvelope struct {
	DeliveryID     uuid.UUID      `json:"delivery_id"`
	EventID        uuid.UUID      `json:"event_id"`
	EventType      string         `json:"event_type"`
	OrganizationID uuid.UUID      `json:"organization_id"`
	ProjectID      *uuid.UUID     `json:"project_id,omitempty"`
	EnvironmentID  *uuid.UUID     `json:"environment_id,omitempty"`
	OccurredAt     time.Time      `json:"occurred_at"`
	Payload        map[string]any `json:"payload"`
}

func (d *HTTPWebhookDispatcher) Dispatch(
	ctx context.Context,
	webhookURL string,
	secret []byte,
	ev *OutboxEvent,
	deliveryID uuid.UUID,
) error {
	if deliveryID == uuid.Nil {
		deliveryID = uuid.Must(uuid.NewV7())
	}

	envelope := webhookEnvelope{
		DeliveryID:     deliveryID,
		EventID:        ev.ID,
		EventType:      ev.EventType,
		OrganizationID: ev.OrganizationID,
		ProjectID:      ev.ProjectID,
		EnvironmentID:  ev.EnvironmentID,
		OccurredAt:     ev.CreatedAt,
		Payload:        ev.Payload,
	}

	body, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}

	timestamp := strconv.FormatInt(d.nowFn().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Iconfigly-Webhook/2.0")
	req.Header.Set(HeaderWebhookEvent, ev.EventType)
	req.Header.Set(HeaderWebhookDelivery, deliveryID.String())
	req.Header.Set(HeaderWebhookTimestamp, timestamp)
	if len(secret) > 0 {
		req.Header.Set(HeaderWebhookSignature, SignWebhookPayload(secret, timestamp, body))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("send webhook request: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook target returned HTTP %d", resp.StatusCode)
	}

	return nil
}

// SignWebhookPayload computes `sha256=<hex>` using HMAC-SHA256 over `<timestamp>.<body>`.
func SignWebhookPayload(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature verifies an X-Iconfigly-Signature-256 header in constant time.
func VerifyWebhookSignature(secret []byte, timestamp string, body []byte, signatureHeader string) bool {
	if len(secret) == 0 || !strings.HasPrefix(signatureHeader, "sha256=") {
		return false
	}
	expected := SignWebhookPayload(secret, timestamp, body)
	return hmac.Equal([]byte(expected), []byte(signatureHeader))
}

// ComputeBackoff computes exponential backoff: 5s * 2^attempts (capped at 5s * 2^10).
func ComputeBackoff(attempts int) time.Duration {
	if attempts < 0 {
		attempts = 0
	}
	if attempts > 10 {
		attempts = 10
	}
	return 5 * time.Second * time.Duration(1<<attempts)
}
