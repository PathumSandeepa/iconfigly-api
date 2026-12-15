package worker

import (
	"context"
	"log/slog"
	"time"
)

const (
	defaultDriftPollInterval  = 30 * time.Second
	defaultHeartbeatStaleTime = 90 * time.Second
	defaultRolloutStallTime   = 10 * time.Minute
	defaultHeartbeatRetention = 7 * 24 * time.Hour
)

type DriftSweeper interface {
	SweepStaleInstances(ctx context.Context, now time.Time, staleAfter time.Duration) (int, error)
	SweepStalledRollouts(ctx context.Context, now time.Time, stallAfter time.Duration) (int, error)
	PruneExpiredHeartbeats(ctx context.Context, olderThan time.Time) (int, error)
}

type DriftWorker struct {
	sweeper      DriftSweeper
	pollInterval time.Duration
	staleAfter   time.Duration
	stallAfter   time.Duration
	retention    time.Duration
	logger       *slog.Logger
}

func NewDriftWorker(
	sweeper DriftSweeper,
	pollInterval time.Duration,
	staleAfter time.Duration,
	stallAfter time.Duration,
	logger *slog.Logger,
) *DriftWorker {
	if pollInterval <= 0 {
		pollInterval = defaultDriftPollInterval
	}
	if staleAfter <= 0 {
		staleAfter = defaultHeartbeatStaleTime
	}
	if stallAfter <= 0 {
		stallAfter = defaultRolloutStallTime
	}
	if logger == nil {
		logger = slog.Default()
	}

	return &DriftWorker{
		sweeper:      sweeper,
		pollInterval: pollInterval,
		staleAfter:   staleAfter,
		stallAfter:   stallAfter,
		retention:    defaultHeartbeatRetention,
		logger:       logger,
	}
}

func (w *DriftWorker) RunOnce(ctx context.Context) (int, error) {
	if w.sweeper == nil {
		return 0, nil
	}

	now := time.Now().UTC()
	staleCount, err := w.sweeper.SweepStaleInstances(ctx, now, w.staleAfter)
	if err != nil {
		return staleCount, err
	}
	if staleCount > 0 {
		w.logger.Warn("marked stale instance heartbeats", slog.Int("count", staleCount))
	}

	stalledCount, err := w.sweeper.SweepStalledRollouts(ctx, now, w.stallAfter)
	if err != nil {
		return staleCount + stalledCount, err
	}
	if stalledCount > 0 {
		w.logger.Warn("marked stalled service rollouts", slog.Int("count", stalledCount))
	}

	prunedCount, err := w.sweeper.PruneExpiredHeartbeats(ctx, now.Add(-w.retention))
	if err != nil {
		return staleCount + stalledCount + prunedCount, err
	}
	if prunedCount > 0 {
		w.logger.Info("pruned historical instance heartbeats", slog.Int("count", prunedCount))
	}

	return staleCount + stalledCount + prunedCount, nil
}

func (w *DriftWorker) Start(ctx context.Context) {
	if _, err := w.RunOnce(ctx); err != nil {
		w.logger.Error("drift worker initial sweep failed", slog.String("error", err.Error()))
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := w.RunOnce(ctx); err != nil {
				w.logger.Error("drift worker sweep failed", slog.String("error", err.Error()))
			}
		}
	}
}
