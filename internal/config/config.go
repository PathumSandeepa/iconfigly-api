package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/shared/redact"
)

const (
	defaultPort                 = "8080"
	defaultSessionCookieName    = "iconfigly_session"
	defaultSessionTTLHours      = 24
	defaultSMTPHost             = "localhost"
	defaultSMTPPort             = 1025
	defaultSMTPFrom             = "noreply@iconfigly.local"
	defaultRunEmbeddedWorker    = true
	defaultWorkerPollIntervalMs = 2000
	defaultOpenBaoAddr          = "http://localhost:8200"
	defaultOpenBaoTimeoutMs     = 5000
	defaultBreakGlassMaxMinutes  = 60
	minBreakGlassMaxMinutes      = 15
	maxBreakGlassMaxMinutes      = 60
	defaultHeartbeatStaleSeconds = 90
	defaultRolloutStallMinutes   = 10
	developmentEnv               = "development"
	masterKeyBytes              = 32
	developmentMasterKeySeed    = "iconfigly-development-master-key"
)

type Config struct {
	DatabaseURL          string
	Port                 string
	Env                  string
	SessionCookieName    string
	SessionTTLHours      int
	MasterKeyHex         string
	SMTPHost             string
	SMTPPort             int
	SMTPFrom             string
	RunEmbeddedWorker    bool
	WorkerPollInterval   time.Duration
	OpenBaoAddr          string
	OpenBaoToken         redact.SecretString
	OpenBaoTimeout        time.Duration
	BreakGlassMaxMinutes  int
	HeartbeatStaleSeconds int
	RolloutStallMinutes   int
}

func Load() (Config, error) {
	databaseURL := os.Getenv("DATABASE_URL")

	if databaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}

	env := getEnv("ICONFIGLY_ENV", developmentEnv)

	sessionTTLHours, err := loadSessionTTLHours()
	if err != nil {
		return Config{}, err
	}

	masterKeyHex, err := loadMasterKeyHex(env)
	if err != nil {
		return Config{}, err
	}

	smtpPort, err := loadSMTPPort()
	if err != nil {
		return Config{}, err
	}

	runEmbeddedWorker, err := loadRunEmbeddedWorker()
	if err != nil {
		return Config{}, err
	}

	workerPollInterval, err := loadPositiveDurationMs("ICONFIGLY_WORKER_POLL_MS", defaultWorkerPollIntervalMs)
	if err != nil {
		return Config{}, err
	}

	openBaoTimeout, err := loadPositiveDurationMs("ICONFIGLY_OPENBAO_TIMEOUT_MS", defaultOpenBaoTimeoutMs)
	if err != nil {
		return Config{}, err
	}

	breakGlassMaxMinutes, err := loadBreakGlassMaxMinutes()
	if err != nil {
		return Config{}, err
	}

	heartbeatStaleSeconds, err := loadPositiveInt("ICONFIGLY_HEARTBEAT_STALE_SECONDS", defaultHeartbeatStaleSeconds)
	if err != nil {
		return Config{}, err
	}

	rolloutStallMinutes, err := loadPositiveInt("ICONFIGLY_ROLLOUT_STALL_MINUTES", defaultRolloutStallMinutes)
	if err != nil {
		return Config{}, err
	}

	return Config{
		DatabaseURL:           databaseURL,
		Port:                  getEnv("PORT", defaultPort),
		Env:                   env,
		SessionCookieName:     getEnv("ICONFIGLY_SESSION_COOKIE", defaultSessionCookieName),
		SessionTTLHours:       sessionTTLHours,
		MasterKeyHex:          masterKeyHex,
		SMTPHost:              getEnv("ICONFIGLY_SMTP_HOST", defaultSMTPHost),
		SMTPPort:              smtpPort,
		SMTPFrom:              getEnv("ICONFIGLY_SMTP_FROM", defaultSMTPFrom),
		RunEmbeddedWorker:     runEmbeddedWorker,
		WorkerPollInterval:    workerPollInterval,
		OpenBaoAddr:           getEnv("ICONFIGLY_OPENBAO_ADDR", defaultOpenBaoAddr),
		OpenBaoToken:          redact.NewSecretString(os.Getenv("ICONFIGLY_OPENBAO_TOKEN")),
		OpenBaoTimeout:        openBaoTimeout,
		BreakGlassMaxMinutes:  breakGlassMaxMinutes,
		HeartbeatStaleSeconds: heartbeatStaleSeconds,
		RolloutStallMinutes:   rolloutStallMinutes,
	}, nil
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return fallback
}

func loadSessionTTLHours() (int, error) {
	raw := os.Getenv("ICONFIGLY_SESSION_TTL_HOURS")

	if raw == "" {
		return defaultSessionTTLHours, nil
	}

	hours, err := strconv.Atoi(raw)
	if err != nil || hours <= 0 {
		return 0, errors.New("ICONFIGLY_SESSION_TTL_HOURS must be a positive integer")
	}

	return hours, nil
}

func loadMasterKeyHex(env string) (string, error) {
	raw := os.Getenv("ICONFIGLY_MASTER_KEY")

	if raw == "" {
		return defaultMasterKeyHex(env)
	}

	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != masterKeyBytes {
		return "", errors.New("ICONFIGLY_MASTER_KEY must be a 64-character hex string")
	}

	return raw, nil
}

func defaultMasterKeyHex(env string) (string, error) {
	if env != developmentEnv {
		return "", errors.New("ICONFIGLY_MASTER_KEY is required outside the development environment")
	}

	sum := sha256.Sum256([]byte(developmentMasterKeySeed))

	return hex.EncodeToString(sum[:]), nil
}

func loadSMTPPort() (int, error) {
	raw := os.Getenv("ICONFIGLY_SMTP_PORT")
	if raw == "" {
		return defaultSMTPPort, nil
	}

	port, err := strconv.Atoi(raw)
	if err != nil || port <= 0 || port > 65535 {
		return 0, errors.New("ICONFIGLY_SMTP_PORT must be an integer between 1 and 65535")
	}

	return port, nil
}

func loadRunEmbeddedWorker() (bool, error) {
	raw := os.Getenv("ICONFIGLY_RUN_EMBEDDED_WORKER")
	if raw == "" {
		return defaultRunEmbeddedWorker, nil
	}

	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		return false, errors.New("ICONFIGLY_RUN_EMBEDDED_WORKER must be a boolean")
	}

	return enabled, nil
}

func loadPositiveDurationMs(envKey string, defaultMs int) (time.Duration, error) {
	raw := os.Getenv(envKey)
	if raw == "" {
		return time.Duration(defaultMs) * time.Millisecond, nil
	}

	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return 0, errors.New(envKey + " must be a positive integer")
	}

	return time.Duration(ms) * time.Millisecond, nil
}

func loadPositiveInt(envKey string, defaultValue int) (int, error) {
	raw := os.Getenv(envKey)
	if raw == "" {
		return defaultValue, nil
	}

	val, err := strconv.Atoi(raw)
	if err != nil || val <= 0 {
		return 0, errors.New(envKey + " must be a positive integer")
	}

	return val, nil
}

func loadBreakGlassMaxMinutes() (int, error) {
	raw := os.Getenv("ICONFIGLY_BREAK_GLASS_MAX_MINUTES")
	if raw == "" {
		return defaultBreakGlassMaxMinutes, nil
	}

	minutes, err := strconv.Atoi(raw)
	if err != nil || minutes < minBreakGlassMaxMinutes || minutes > maxBreakGlassMaxMinutes {
		return 0, errors.New("ICONFIGLY_BREAK_GLASS_MAX_MINUTES must be an integer between 15 and 60")
	}

	return minutes, nil
}
