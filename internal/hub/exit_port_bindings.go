package hub

import (
	"context"
	"net/http"
	"time"
)

func (s *Service) flushExitPortBindings(ctx context.Context, exitID string) error {
	if !s.broker.IsOnline(exitID) {
		return nil
	}
	mu := s.getCleanupMutex(exitID)
	mu.Lock()
	defer mu.Unlock()

	for ctx.Err() == nil {
		bindings, err := s.repo.PendingExitPortBindings(ctx, exitID)
		if err != nil || len(bindings) == 0 {
			return err
		}
		_, err = s.CallNodeJSONWithTimeout(ctx, exitID, http.MethodPost,
			"/agent/v1/exit/slots/bind-ports", bindings, nil, 15*time.Second)
		if err != nil {
			return err
		}
		if err := s.repo.AckExitPortBindings(ctx, exitID, bindings); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *Service) exitPortBindingLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.exitPortWake:
		case <-ticker.C:
		}
		ids, err := s.repo.ExitsWithPendingPortBindings(s.ctx)
		if err != nil {
			s.logger.Warn("list exit port bindings", "err", err)
			continue
		}
		for _, id := range ids {
			ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
			err := s.flushExitPortBindings(ctx, id)
			cancel()
			if err != nil && s.ctx.Err() == nil {
				s.logger.Warn("sync exit port bindings", "exit_id", id, "err", err)
			}
		}
	}
}
