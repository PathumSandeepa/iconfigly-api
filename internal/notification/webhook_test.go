package notification

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHTTPWebhookDispatcher_SignsHeadersAndVerifiesHMAC(t *testing.T) {
	var (
		gotEvent     string
		gotDelivery  string
		gotTimestamp string
		gotSignature string
		gotBody      []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = r.Header.Get(HeaderWebhookEvent)
		gotDelivery = r.Header.Get(HeaderWebhookDelivery)
		gotTimestamp = r.Header.Get(HeaderWebhookTimestamp)
		gotSignature = r.Header.Get(HeaderWebhookSignature)
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read webhook body: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	dispatcher := NewHTTPWebhookDispatcher(2 * time.Second)
	fixedTime := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	dispatcher.nowFn = func() time.Time { return fixedTime }

	orgID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())
	ev, err := NewOutboxEvent(orgID, &projID, nil, EventChangeApplied, map[string]any{
		"title":      "Rotate payment timeout",
		"risk_level": "HIGH",
	})
	if err != nil {
		t.Fatalf("NewOutboxEvent: %v", err)
	}

	secret := []byte("super-secret-signing-key")
	deliveryID := uuid.Must(uuid.NewV7())

	if err := dispatcher.Dispatch(context.Background(), srv.URL, secret, ev, deliveryID); err != nil {
		t.Fatalf("Dispatch failed: %v", err)
	}

	if gotEvent != EventChangeApplied {
		t.Fatalf("expected event %q, got %q", EventChangeApplied, gotEvent)
	}
	if gotDelivery != deliveryID.String() {
		t.Fatalf("expected delivery %q, got %q", deliveryID.String(), gotDelivery)
	}
	if gotTimestamp != "1795953600" {
		t.Fatalf("expected unix timestamp 1795953600, got %q", gotTimestamp)
	}
	if !VerifyWebhookSignature(secret, gotTimestamp, gotBody, gotSignature) {
		t.Fatalf("signature %q failed verification", gotSignature)
	}
	if VerifyWebhookSignature([]byte("wrong-secret"), gotTimestamp, gotBody, gotSignature) {
		t.Fatalf("signature unexpectedly verified with wrong secret")
	}

	var parsed webhookEnvelope
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatalf("unmarshal webhook JSON: %v", err)
	}
	if parsed.EventID != ev.ID || parsed.DeliveryID != deliveryID {
		t.Fatalf("unexpected envelope ids: %+v", parsed)
	}
}

func TestHTTPWebhookDispatcher_ReturnsErrorOnNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dispatcher := NewHTTPWebhookDispatcher(2 * time.Second)
	ev, _ := NewOutboxEvent(uuid.Must(uuid.NewV7()), nil, nil, EventChangeRejected, nil)

	if err := dispatcher.Dispatch(context.Background(), srv.URL, nil, ev, uuid.Must(uuid.NewV7())); err == nil {
		t.Fatal("expected error for HTTP 500 response, got nil")
	}
}

func TestComputeBackoff(t *testing.T) {
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{attempts: 0, want: 5 * time.Second},
		{attempts: 1, want: 10 * time.Second},
		{attempts: 2, want: 20 * time.Second},
		{attempts: 3, want: 40 * time.Second},
		{attempts: 4, want: 80 * time.Second},
	}
	for _, tc := range cases {
		if got := ComputeBackoff(tc.attempts); got != tc.want {
			t.Fatalf("ComputeBackoff(%d) = %s, want %s", tc.attempts, got, tc.want)
		}
	}
}

func TestNewNotificationRuleValidation(t *testing.T) {
	orgID := uuid.Must(uuid.NewV7())
	projID := uuid.Must(uuid.NewV7())

	if _, err := NewNotificationRule(orgID, projID, CreateRuleCmd{
		Name:       "Prod Webhook",
		EventTypes: []string{EventChangeSubmitted},
		Channels:   []ChannelType{ChannelWebhook},
		WebhookURL: "not-a-url",
	}, nil); err == nil {
		t.Fatal("expected validation error for invalid webhook URL")
	}

	rule, err := NewNotificationRule(orgID, projID, CreateRuleCmd{
		Name:       "Prod Alerts",
		EventTypes: []string{EventChangeSubmitted, EventChangeSubmitted},
		Channels:   []ChannelType{ChannelWebhook, ChannelInApp},
		WebhookURL: "https://hooks.example.com/iconfigly",
	}, []byte("encrypted-secret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rule.EventTypes) != 1 || len(rule.Channels) != 2 || !rule.HasWebhookSecret {
		t.Fatalf("unexpected normalized rule: %+v", rule)
	}
}
