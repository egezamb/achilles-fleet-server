package store

import (
	"context"
	"log/slog"
	"time"
)

const (
	// graceAfterStart is how long Retain waits before it deletes anything.
	// While the server was down no report arrived, so after a long outage
	// every device looks gone until it had the chance to report again, which
	// an agent does every few hours.
	graceAfterStart = 24 * time.Hour
	sweepEvery      = time.Hour
)

// Retain deletes the devices that have not reported for keep, hourly, until
// ctx is done. The first time is a day after the start.
func (s *Store) Retain(ctx context.Context, keep time.Duration) {
	s.retain(ctx, keep, graceAfterStart, sweepEvery)
}

func (s *Store) retain(ctx context.Context, keep, grace, every time.Duration) {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		n, err := s.Forget(ctx, time.Now().Add(-keep))
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Error("forget devices", "err", err)
		case n > 0:
			slog.Info("forgot devices that stopped reporting", "devices", n, "after", keep.String())
		}
		timer.Reset(every)
	}
}
