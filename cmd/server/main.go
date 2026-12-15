package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/PathumSandeepa/iconfigly-api/internal/config"
	"github.com/PathumSandeepa/iconfigly-api/internal/database"
	"github.com/PathumSandeepa/iconfigly-api/internal/server"
	"github.com/PathumSandeepa/iconfigly-api/internal/version"
)

const shutdownTimeout = 10 * time.Second

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	if err := run(logger); err != nil {
		logger.Error("iconfigly-api stopped with an error", "error", err)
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
		return fmt.Errorf("initialize server runtime: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var workerWG sync.WaitGroup
	if cfg.RunEmbeddedWorker {
		logger.Info("starting embedded background workers", "poll_interval", cfg.WorkerPollInterval.String())
		workerWG.Add(3)
		go func() {
			defer workerWG.Done()
			rt.OutboxWorker.Start(ctx)
		}()
		go func() {
			defer workerWG.Done()
			rt.ExpiryWorker.Start(ctx)
		}()
		go func() {
			defer workerWG.Done()
			rt.DriftWorker.Start(ctx)
		}()
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("iconfigly-api starting",
			"port", cfg.Port,
			"env", cfg.Env,
			"version", version.Current(),
			"openbao_addr", cfg.OpenBaoAddr,
			"openbao_configured", !cfg.OpenBaoToken.IsEmpty(),
			"openbao_timeout_ms", cfg.OpenBaoTimeout.Milliseconds(),
			"break_glass_max_minutes", cfg.BreakGlassMaxMinutes,
		)
		serverErr <- rt.HTTPServer.ListenAndServe()
	}()

	var serveErr error
	select {
	case err := <-serverErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = fmt.Errorf("http server: %w", err)
		}
		stop()
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	if err := rt.HTTPServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		workerWG.Wait()
		return fmt.Errorf("graceful shutdown: %w", err)
	}

	workerWG.Wait()
	if serveErr != nil {
		return serveErr
	}

	logger.Info("iconfigly-api stopped")

	return nil
}
