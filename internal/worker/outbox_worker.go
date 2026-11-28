package worker

import (
	"context"
	"log/slog"
	"time"
)

type OutboxProcessor interface {
	ProcessPendingOutboxBatch(ctx context.Context, now time.Time, limit int) (int, error)
}

type OutboxWorker struct {
	processor    OutboxProcessor
	pollInterval time.Duration
	batchSize    int
	logger       *slog.Logger
}

func NewOutboxWorker(
	processor OutboxProcessor,
	pollInterval time.Duration,
	batchSize int,
	logger *slog.Logger,
) *OutboxWorker {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	if batchSize <= 0 {
		batchSize = 20
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &OutboxWorker{
		processor:    processor,
		pollInterval: pollInterval,
		batchSize:    batchSize,
		logger:       logger,
	}
}

func (w *OutboxWorker) RunOnce(ctx context.Context) (int, error) {
	if w.processor == nil {
		return 0, nil
	}
	return w.processor.ProcessPendingOutboxBatch(ctx, time.Now().UTC(), w.batchSize)
}

func (w *OutboxWorker) Start(ctx context.Context) {
	w.drainTick(ctx)

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.drainTick(ctx)
		}
	}
}

func (w *OutboxWorker) drainTick(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := w.RunOnce(ctx)
		if err != nil {
			w.logger.Error("outbox worker tick failed", slog.String("error", err.Error()))
			return
		}
		if n < w.batchSize {
			return
		}
	}
}
