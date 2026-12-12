package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	shodan "github.com/mar0ls/shodan_go/api"
)

// withRetry runs a read request, retrying transient failures up to maxRetries attempts.
// Non-retryable API errors (4xx except 429) and canceled contexts fail immediately.
// The wait is baseDelay times the attempt number, or Retry-After when that is longer;
// pass 0 to skip waiting (tests). Do not use it for requests that change state.
func withRetry[T any](ctx context.Context, label string, baseDelay time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	var err error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return zero, ctxErr
		}
		var res T
		res, err = fn(ctx)
		if err == nil {
			return res, nil
		}
		if !shodan.IsRetryableError(err) || ctx.Err() != nil {
			return zero, err
		}
		log.Printf("%s attempt %d failed: %v", label, attempt, err)
		if attempt < maxRetries && baseDelay > 0 {
			wait := time.Duration(attempt) * baseDelay
			var apiErr *shodan.APIError
			if errors.As(err, &apiErr) && apiErr.RetryAfter > wait {
				wait = apiErr.RetryAfter
			}
			log.Printf("retrying in %v...", wait)
			if sleepErr := sleepContext(ctx, wait); sleepErr != nil {
				return zero, sleepErr
			}
		}
	}
	return zero, fmt.Errorf("all %d attempts failed: %w", maxRetries, err)
}
