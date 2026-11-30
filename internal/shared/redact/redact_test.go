package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

func TestSecretStringNeverLeaksInFmtSlogOrJSON(t *testing.T) {
	const rawSecret = "super-sensitive-db-pass-987654"
	s := NewSecretString(rawSecret)

	if s.IsEmpty() {
		t.Fatal("expected non-empty SecretString")
	}
	if !NewSecretString("").IsEmpty() {
		t.Fatal("expected empty SecretString to report IsEmpty() == true")
	}
	if got := s.Expose(); got != rawSecret {
		t.Fatalf("Expose() = %q, want %q", got, rawSecret)
	}

	type holder struct {
		Username string       `json:"username"`
		Secret   SecretString `json:"secret"`
	}
	h := holder{Username: "v-token-user", Secret: s}

	fmtOut := fmt.Sprintf("%s | %v | %+v | %#v | %+v", s, s, s, s, h)
	if strings.Contains(fmtOut, rawSecret) {
		t.Fatalf("fmt output leaked raw secret: %s", fmtOut)
	}
	if !strings.Contains(fmtOut, RedactedPlaceholder) {
		t.Fatalf("expected %q in fmt output, got %s", RedactedPlaceholder, fmtOut)
	}

	jsonBytes, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(SecretString): %v", err)
	}
	if string(jsonBytes) != `"[REDACTED]"` {
		t.Fatalf("json.Marshal(SecretString) = %s, want %q", string(jsonBytes), `"[REDACTED]"`)
	}

	structJSON, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("json.Marshal(holder): %v", err)
	}
	if strings.Contains(string(structJSON), rawSecret) {
		t.Fatalf("json.Marshal(holder) leaked raw secret: %s", string(structJSON))
	}

	textBytes, err := s.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText(): %v", err)
	}
	if string(textBytes) != RedactedPlaceholder {
		t.Fatalf("MarshalText() = %q, want %q", string(textBytes), RedactedPlaceholder)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("resolved secret", "secret", s, "payload", h)

	logOutput := logBuf.String()
	if strings.Contains(logOutput, rawSecret) {
		t.Fatalf("slog output leaked raw secret: %s", logOutput)
	}
	if !strings.Contains(logOutput, RedactedPlaceholder) {
		t.Fatalf("expected %q in slog output, got %s", RedactedPlaceholder, logOutput)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	sensitive := []string{
		"password",
		"DB_PASSWORD",
		"clientSecret",
		"access_token",
		"private_key_pem",
		"db_credential",
		"Authorization",
		"api_key",
		"x-apikey",
		"user_passwd",
	}
	for _, k := range sensitive {
		if !IsSensitiveKey(k) {
			t.Errorf("expected IsSensitiveKey(%q) to be true", k)
		}
	}

	benign := []string{
		"",
		"   ",
		"username",
		"host",
		"port",
		"version_hint",
		"environment",
		"openbao_lease_id",
	}
	for _, k := range benign {
		if IsSensitiveKey(k) {
			t.Errorf("expected IsSensitiveKey(%q) to be false", k)
		}
	}
}

func TestSanitizeMapMasksNestedSensitiveKeys(t *testing.T) {
	if got := SanitizeMap(nil); len(got) != 0 {
		t.Fatalf("SanitizeMap(nil) = %#v, want empty map", got)
	}

	wrapped := NewSecretString("wrapped-secret-val")
	input := map[string]any{
		"environment": "PROD",
		"password":    "plain-pass",
		"nested": map[string]any{
			"host":          "postgres",
			"CLIENT_SECRET": "top-secret",
			"authToken":     "tok-123",
			"deep_value":    wrapped,
			"deep_ptr":      &wrapped,
			"nil_ptr":       (*SecretString)(nil),
		},
		"headers": map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer icfg_pat_xyz",
		},
		"items": []any{
			map[string]any{
				"name":       "primary",
				"api_key":    "key-999",
				"ephemeral":  NewSecretString("dyn-pass"),
			},
		},
		"submaps": []map[string]any{
			{
				"private_key": "pem-data",
				"version":     2,
			},
		},
	}

	sanitized := SanitizeMap(input)

	// Input map must not be mutated.
	if input["password"] != "plain-pass" {
		t.Fatalf("input map was mutated: password=%v", input["password"])
	}
	if origNested := input["nested"].(map[string]any); origNested["CLIENT_SECRET"] != "top-secret" {
		t.Fatalf("input nested map was mutated: CLIENT_SECRET=%v", origNested["CLIENT_SECRET"])
	}

	// Verify redacted fields & preserved benign fields.
	if sanitized["environment"] != "PROD" {
		t.Fatalf("environment = %v, want PROD", sanitized["environment"])
	}
	if sanitized["password"] != RedactedPlaceholder {
		t.Fatalf("password = %v, want %s", sanitized["password"], RedactedPlaceholder)
	}

	nested := sanitized["nested"].(map[string]any)
	if nested["host"] != "postgres" {
		t.Fatalf("nested.host = %v, want postgres", nested["host"])
	}
	for _, key := range []string{"CLIENT_SECRET", "authToken", "deep_value", "deep_ptr"} {
		if nested[key] != RedactedPlaceholder {
			t.Fatalf("nested[%q] = %v, want %s", key, nested[key], RedactedPlaceholder)
		}
	}
	if nested["nil_ptr"] != nil {
		t.Fatalf("nested[nil_ptr] = %v, want nil", nested["nil_ptr"])
	}

	headers := sanitized["headers"].(map[string]any)
	if headers["Content-Type"] != "application/json" {
		t.Fatalf("headers[Content-Type] = %v", headers["Content-Type"])
	}
	if headers["Authorization"] != RedactedPlaceholder {
		t.Fatalf("headers[Authorization] = %v, want %s", headers["Authorization"], RedactedPlaceholder)
	}

	items := sanitized["items"].([]any)
	item0 := items[0].(map[string]any)
	if item0["name"] != "primary" || item0["api_key"] != RedactedPlaceholder || item0["ephemeral"] != RedactedPlaceholder {
		t.Fatalf("unexpected sanitized item0: %#v", item0)
	}

	submaps := sanitized["submaps"].([]any)
	sub0 := submaps[0].(map[string]any)
	if sub0["private_key"] != RedactedPlaceholder || !reflect.DeepEqual(sub0["version"], 2) {
		t.Fatalf("unexpected sanitized sub0: %#v", sub0)
	}

	serialized, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatalf("json.Marshal(sanitized): %v", err)
	}
	for _, leaked := range []string{"plain-pass", "top-secret", "tok-123", "wrapped-secret-val", "Bearer icfg_pat_xyz", "key-999", "dyn-pass", "pem-data"} {
		if strings.Contains(string(serialized), leaked) {
			t.Fatalf("sanitized JSON leaked %q: %s", leaked, string(serialized))
		}
	}
}
