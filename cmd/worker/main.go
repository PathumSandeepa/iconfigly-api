package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/PathumSandeepa/iconfigly-api/internal/config"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/server"
	"github.com/PathumSandeepa/iconfigly-api/internal/version"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	if err := run(logger); err != nil {
		logger.Error("iconfigly-worker stopped with an error", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	db, err := database.NewPostgres(cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	defer db.Close()

	rt, err := server.NewRuntime(cfg, db, logger)
	if err != nil {
		return fmt.Errorf("initialize background workers: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("iconfigly-worker starting",
		"env", cfg.Env,
		"version", version.Current(),
		"poll_interval", cfg.WorkerPollInterval.String(),
		"openbao_addr", cfg.OpenBaoAddr,
		"openbao_configured", !cfg.OpenBaoToken.IsEmpty(),
		"openbao_timeout_ms", cfg.OpenBaoTimeout.Milliseconds(),
		"break_glass_max_minutes", cfg.BreakGlassMaxMinutes,
		"heartbeat_stale_seconds", cfg.HeartbeatStaleSeconds,
		"rollout_stall_minutes", cfg.RolloutStallMinutes,
	)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		rt.OutboxWorker.Start(ctx)
	}()
	go func() {
		defer wg.Done()
		rt.ExpiryWorker.Start(ctx)
	}()
	go func() {
		defer wg.Done()
		rt.DriftWorker.Start(ctx)
	}()

	<-ctx.Done()
	logger.Info("worker shutdown signal received, draining in-flight jobs")
	wg.Wait()
	logger.Info("iconfigly-worker stopped")

	return nil
}
