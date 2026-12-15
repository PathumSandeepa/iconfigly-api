package config

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/crypto"
	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
)

const validMasterKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func clearOptionalEnv(t *testing.T) {
	t.Helper()

	for _, key := range []string{
		"PORT",
		"ICONFIGLY_ENV",
		"ICONFIGLY_SESSION_COOKIE",
		"ICONFIGLY_SESSION_TTL_HOURS",
		"ICONFIGLY_MASTER_KEY",
		"ICONFIGLY_SMTP_HOST",
		"ICONFIGLY_SMTP_PORT",
		"ICONFIGLY_SMTP_FROM",
		"ICONFIGLY_RUN_EMBEDDED_WORKER",
		"ICONFIGLY_WORKER_POLL_MS",
		"ICONFIGLY_OPENBAO_ADDR",
		"ICONFIGLY_OPENBAO_TOKEN",
		"ICONFIGLY_OPENBAO_TIMEOUT_MS",
		"ICONFIGLY_BREAK_GLASS_MAX_MINUTES",
		"ICONFIGLY_HEARTBEAT_STALE_SECONDS",
		"ICONFIGLY_ROLLOUT_STALL_MINUTES",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadRequiresDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("PORT", "")

	_, err := Load()

	if err == nil {
		t.Fatal("expected error when DATABASE_URL is missing")
	}
}

func TestLoadUsesDefaultPort(t *testing.T) {
	clearOptionalEnv(t)
	t.Setenv("DATABASE_URL", "postgres://example")

	cfg, err := Load()

	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if cfg.Port != "8080" {
		t.Fatalf("expected port 8080, got %s", cfg.Port)
	}
}

func TestLoadUsesDefaults(t *testing.T) {
	clearOptionalEnv(t)
	t.Setenv("DATABASE_URL", "postgres://example")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if cfg.Env != "development" {
		t.Fatalf("expected env development, got %s", cfg.Env)
	}
	if cfg.SessionCookieName != "iconfigly_session" {
		t.Fatalf("expected default cookie name, got %s", cfg.SessionCookieName)
	}
	if cfg.SessionTTLHours != 24 {
		t.Fatalf("expected default session TTL 24, got %d", cfg.SessionTTLHours)
	}
	if len(cfg.MasterKeyHex) != 64 {
		t.Fatalf("expected a 64-character development master key, got %d", len(cfg.MasterKeyHex))
	}
	if cfg.SMTPHost != "localhost" {
		t.Fatalf("expected default SMTP host localhost, got %s", cfg.SMTPHost)
	}
	if cfg.SMTPPort != 1025 {
		t.Fatalf("expected default SMTP port 1025, got %d", cfg.SMTPPort)
	}
	if cfg.SMTPFrom != "noreply@iconfigly.local" {
		t.Fatalf("expected default SMTP from noreply@iconfigly.local, got %s", cfg.SMTPFrom)
	}
	if !cfg.RunEmbeddedWorker {
		t.Fatal("expected embedded worker to be enabled by default")
	}
	if cfg.WorkerPollInterval != 2000*time.Millisecond {
		t.Fatalf("expected default worker poll interval 2000ms, got %s", cfg.WorkerPollInterval)
	}
	if cfg.OpenBaoAddr != "http://localhost:8200" {
		t.Fatalf("expected default OpenBao addr http://localhost:8200, got %s", cfg.OpenBaoAddr)
	}
	if !cfg.OpenBaoToken.IsEmpty() {
		t.Fatal("expected OpenBao token to be empty by default")
	}
	if cfg.OpenBaoTimeout != 5000*time.Millisecond {
		t.Fatalf("expected default OpenBao timeout 5000ms, got %s", cfg.OpenBaoTimeout)
	}
	if cfg.BreakGlassMaxMinutes != 60 {
		t.Fatalf("expected default BreakGlassMaxMinutes 60, got %d", cfg.BreakGlassMaxMinutes)
	}
	if cfg.HeartbeatStaleSeconds != 90 {
		t.Fatalf("expected default HeartbeatStaleSeconds 90, got %d", cfg.HeartbeatStaleSeconds)
	}
	if cfg.RolloutStallMinutes != 10 {
		t.Fatalf("expected default RolloutStallMinutes 10, got %d", cfg.RolloutStallMinutes)
	}
}

func TestLoadReadsOverrides(t *testing.T) {
	clearOptionalEnv(t)
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("PORT", "9090")
	t.Setenv("ICONFIGLY_ENV", "production")
	t.Setenv("ICONFIGLY_SESSION_COOKIE", "custom_session")
	t.Setenv("ICONFIGLY_SESSION_TTL_HOURS", "48")
	t.Setenv("ICONFIGLY_MASTER_KEY", validMasterKey)
	t.Setenv("ICONFIGLY_SMTP_HOST", "mailpit")
	t.Setenv("ICONFIGLY_SMTP_PORT", "2525")
	t.Setenv("ICONFIGLY_SMTP_FROM", "alerts@example.com")
	t.Setenv("ICONFIGLY_RUN_EMBEDDED_WORKER", "false")
	t.Setenv("ICONFIGLY_WORKER_POLL_MS", "500")
	t.Setenv("ICONFIGLY_OPENBAO_ADDR", "http://openbao:8200")
	t.Setenv("ICONFIGLY_OPENBAO_TOKEN", "s.secret-root-token")
	t.Setenv("ICONFIGLY_OPENBAO_TIMEOUT_MS", "2500")
	t.Setenv("ICONFIGLY_BREAK_GLASS_MAX_MINUTES", "45")
	t.Setenv("ICONFIGLY_HEARTBEAT_STALE_SECONDS", "120")
	t.Setenv("ICONFIGLY_ROLLOUT_STALL_MINUTES", "15")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if cfg.Port != "9090" || cfg.Env != "production" || cfg.SessionCookieName != "custom_session" ||
		cfg.SessionTTLHours != 48 || cfg.MasterKeyHex != validMasterKey ||
		cfg.SMTPHost != "mailpit" || cfg.SMTPPort != 2525 || cfg.SMTPFrom != "alerts@example.com" ||
		cfg.RunEmbeddedWorker || cfg.WorkerPollInterval != 500*time.Millisecond ||
		cfg.OpenBaoAddr != "http://openbao:8200" || cfg.OpenBaoToken.Expose() != "s.secret-root-token" ||
		cfg.OpenBaoTimeout != 2500*time.Millisecond || cfg.BreakGlassMaxMinutes != 45 ||
		cfg.HeartbeatStaleSeconds != 120 || cfg.RolloutStallMinutes != 15 {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	dumped := fmt.Sprintf("%+v", cfg)
	if strings.Contains(dumped, "s.secret-root-token") {
		t.Fatal("expected formatting Config never to leak OpenBaoToken")
	}
	if !strings.Contains(dumped, redact.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in formatted Config, got %s", dumped)
	}
}

func TestLoadDevelopmentMasterKeyIsDeterministic(t *testing.T) {
	clearOptionalEnv(t)
	t.Setenv("DATABASE_URL", "postgres://example")

	first, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	second, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if first.MasterKeyHex != second.MasterKeyHex {
		t.Fatal("expected the development master key to be stable between loads")
	}

	cipher, err := crypto.NewEnvelopeCipher(first.MasterKeyHex)
	if err != nil {
		t.Fatalf("expected development master key to initialize EnvelopeCipher: %v", err)
	}
	sealed, err := cipher.Encrypt([]byte("whsec_dev"))
	if err != nil {
		t.Fatalf("encrypt with dev cipher: %v", err)
	}
	opened, err := cipher.Decrypt(sealed)
	if err != nil || string(opened) != "whsec_dev" {
		t.Fatalf("decrypt with dev cipher: got %q, err %v", string(opened), err)
	}
}

func TestLoadRequiresMasterKeyOutsideDevelopment(t *testing.T) {
	clearOptionalEnv(t)
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("ICONFIGLY_ENV", "production")

	_, err := Load()

	if err == nil || !strings.Contains(err.Error(), "ICONFIGLY_MASTER_KEY") {
		t.Fatalf("expected a master key error, got %v", err)
	}
}

func TestLoadRejectsInvalidMasterKey(t *testing.T) {
	tests := []struct {
		name string
		key  string
	}{
		{"not hex", strings.Repeat("z", 64)},
		{"too short", "abcd"},
		{"too long", validMasterKey + "00"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_MASTER_KEY", tt.key)

			if _, err := Load(); err == nil {
				t.Fatal("expected an error for an invalid master key")
			}
		})
	}
}

func TestLoadRejectsInvalidSessionTTL(t *testing.T) {
	for _, value := range []string{"abc", "0", "-5", "1.5"} {
		t.Run(value, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_SESSION_TTL_HOURS", value)

			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for TTL %q", value)
			}
		})
	}
}

func TestLoadRejectsInvalidSMTPPort(t *testing.T) {
	for _, value := range []string{"abc", "0", "-1", "65536", "1025.5"} {
		t.Run(value, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_SMTP_PORT", value)

			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for SMTP port %q", value)
			}
		})
	}
}

func TestLoadRejectsInvalidRunEmbeddedWorker(t *testing.T) {
	for _, value := range []string{"yes", "no", "invalid", "2"} {
		t.Run(value, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_RUN_EMBEDDED_WORKER", value)

			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for RunEmbeddedWorker %q", value)
			}
		})
	}
}

func TestLoadRejectsInvalidWorkerPollInterval(t *testing.T) {
	for _, value := range []string{"abc", "0", "-100", "2.5"} {
		t.Run(value, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_WORKER_POLL_MS", value)

			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for worker poll interval %q", value)
			}
		})
	}
}

func TestLoadRejectsInvalidOpenBaoTimeout(t *testing.T) {
	for _, value := range []string{"abc", "0", "-50", "1.5"} {
		t.Run(value, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_OPENBAO_TIMEOUT_MS", value)

			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for OpenBao timeout %q", value)
			}
		})
	}
}

func TestLoadRejectsInvalidBreakGlassMaxMinutes(t *testing.T) {
	for _, value := range []string{"abc", "0", "14", "61", "30.5"} {
		t.Run(value, func(t *testing.T) {
			clearOptionalEnv(t)
			t.Setenv("DATABASE_URL", "postgres://example")
			t.Setenv("ICONFIGLY_BREAK_GLASS_MAX_MINUTES", value)

			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for BreakGlassMaxMinutes %q", value)
			}
		})
	}
}

func TestLoadRejectsInvalidTelemetryTimeouts(t *testing.T) {
	for _, envKey := range []string{"ICONFIGLY_HEARTBEAT_STALE_SECONDS", "ICONFIGLY_ROLLOUT_STALL_MINUTES"} {
		for _, value := range []string{"abc", "0", "-5", "1.5"} {
			t.Run(envKey+"_"+value, func(t *testing.T) {
				clearOptionalEnv(t)
				t.Setenv("DATABASE_URL", "postgres://example")
				t.Setenv(envKey, value)

				if _, err := Load(); err == nil {
					t.Fatalf("expected an error for %s=%q", envKey, value)
				}
			})
		}
	}
}
