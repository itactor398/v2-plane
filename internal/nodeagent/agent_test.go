package nodeagent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryIntervalCapsLongSyncIntervals(t *testing.T) {
	agent, err := New(Config{
		APIBaseURL:   "http://127.0.0.1:9090",
		NodeToken:    "token",
		SyncInterval: 45 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected agent init error: %v", err)
	}
	if got := agent.retryInterval(); got != defaultRetryInterval {
		t.Fatalf("expected retry interval %s, got %s", defaultRetryInterval, got)
	}

	agent.cfg.SyncInterval = 3 * time.Second
	if got := agent.retryInterval(); got != 3*time.Second {
		t.Fatalf("expected retry interval to follow shorter sync interval, got %s", got)
	}
}

func TestRunRetriesAfterSyncFailure(t *testing.T) {
	agent, err := New(Config{
		APIBaseURL:   "http://127.0.0.1:9090",
		NodeToken:    "token",
		SyncInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("unexpected agent init error: %v", err)
	}

	var calls atomic.Int32
	succeeded := make(chan struct{}, 1)
	agent.logf = func(string, ...any) {}
	agent.runSync = func(ctx context.Context) error {
		call := calls.Add(1)
		if call == 1 {
			return errors.New("temporary control plane outage")
		}
		select {
		case succeeded <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- agent.Run(ctx)
	}()

	select {
	case <-succeeded:
		cancel()
	case <-time.After(250 * time.Millisecond):
		t.Fatal("expected agent to retry after initial sync failure")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected run loop to exit cleanly after cancellation, got %v", err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("expected agent run loop to stop after cancellation")
	}

	if got := calls.Load(); got < 2 {
		t.Fatalf("expected at least two sync attempts, got %d", got)
	}
}
