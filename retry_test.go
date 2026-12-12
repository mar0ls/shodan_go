package main

import (
	"context"
	"errors"
	"testing"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

func rateLimited(after time.Duration) error {
	return &shodan.APIError{StatusCode: 429, Status: "429 Too Many Requests", RetryAfter: after}
}

func TestWithRetry(t *testing.T) {
	t.Run("waits for Retry-After when it is longer than the backoff", func(t *testing.T) {
		calls := 0
		start := time.Now()
		_, err := withRetry(context.Background(), "x", time.Millisecond, func(context.Context) (int, error) {
			calls++
			if calls == 1 {
				return 0, rateLimited(60 * time.Millisecond)
			}
			return 1, nil
		})
		if err != nil || calls != 2 || time.Since(start) < 60*time.Millisecond {
			t.Errorf("calls = %d, waited %v, err = %v", calls, time.Since(start), err)
		}
	})

	t.Run("cancellation interrupts the wait", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err := withRetry(ctx, "x", time.Millisecond, func(context.Context) (int, error) {
			return 0, rateLimited(time.Minute)
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want deadline exceeded", err)
		}
	})

	t.Run("canceled context makes no request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := withRetry(ctx, "x", 0, func(context.Context) (int, error) {
			t.Fatal("request made")
			return 0, nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want canceled", err)
		}
	})

	t.Run("gives up after maxRetries and keeps the cause", func(t *testing.T) {
		calls := 0
		_, err := withRetry(context.Background(), "x", 0, func(context.Context) (int, error) {
			calls++
			return 0, rateLimited(0)
		})
		var apiErr *shodan.APIError
		if calls != maxRetries || !errors.As(err, &apiErr) {
			t.Errorf("calls = %d, err = %v", calls, err)
		}
	})
}

// An interrupted batch must fail instead of printing partial results as complete.
func TestCanceledBatchReportsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, concurrency := range []int{1, 4} {
		_, errs := runConcurrent(ctx, []string{"a", "b"}, concurrency, false, func(c context.Context, s string) (string, error) {
			return s, c.Err()
		})
		if err := batchError(ctx, errs); !errors.Is(err, context.Canceled) {
			t.Errorf("concurrency %d: err = %v, want canceled", concurrency, err)
		}
	}
}
