package worker

import (
	"context"
	"log/slog"
	"time"
)

type LeaseExpirer interface {
	ExpireOverdueLeases(ctx context.Context, now time.Time) (int, error)
}

type ExpiryWorker struct {
	expirer      LeaseExpirer
	pollInterval time.Duration
	logger       *slog.Logger
}

func NewExpiryWorker(
	expirer LeaseExpirer,
	pollInterval time.Duration,
	logger *slog.Logger,
) *ExpiryWorker {
	if pollInterval <= 0 {
		pollInterval = 30 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &ExpiryWorker{
		expirer:      expirer,
		pollInterval: pollInterval,
		logger:       logger,
	}
}

func (w *ExpiryWorker) RunOnce(ctx context.Context) (int, error) {
	if w.expirer == nil {
		return 0, nil
	}
	return w.expirer.ExpireOverdueLeases(ctx, time.Now().UTC())
}

func (w *ExpiryWorker) Start(ctx context.Context) {
	if _, err := w.RunOnce(ctx); err != nil {
		w.logger.Error("expiry worker initial sweep failed", slog.String("error", err.Error()))
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := w.RunOnce(ctx); err != nil {
				w.logger.Error("expiry worker sweep failed", slog.String("error", err.Error()))
			}
		}
	}
}
