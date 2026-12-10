package awid

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// registryReadAttempts is how many times one throttled read is made in all
// (the Python SDK's _READ_ATTEMPTS).
const registryReadAttempts = 3

// registryReadWaitMax is the longest wait a read makes: the registry's read
// limits are counted over at most this window (awid/ratelimit.py).
const registryReadWaitMax = time.Minute

type registryReadWaitKey struct{}

// WithRegistryReadWait marks ctx as one whose registry reads wait out a 429:
// a read waits the Retry-After the registry gave and is made again, when that
// is at most a minute and ends before until and before ctx does. In any other
// context a 429 fails the read at once, so a registry a message's sender chose
// cannot stall its reader. No write is ever made again.
func WithRegistryReadWait(ctx context.Context, until time.Time) context.Context {
	return context.WithValue(ctx, registryReadWaitKey{}, until)
}

// waitOutRegistryThrottle reports whether the read that failed with err, made
// attempt times before it, is to be made again, once it has waited.
func waitOutRegistryThrottle(ctx context.Context, err error, attempt int) bool {
	var refused *RegistryError
	until, waits := ctx.Value(registryReadWaitKey{}).(time.Time)
	if !waits || attempt+1 >= registryReadAttempts ||
		!errors.As(err, &refused) || refused.StatusCode != http.StatusTooManyRequests {
		return false
	}
	// The registry answers in whole seconds (awid/ratelimit.py).
	seconds, parseErr := strconv.ParseUint(refused.RetryAfter, 10, 16)
	wait := time.Duration(seconds) * time.Second
	if parseErr != nil || wait > registryReadWaitMax || time.Until(until) <= wait {
		return false
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
		return false
	}
	// A zero hint still yields.
	timer := time.NewTimer(max(wait, 50*time.Millisecond))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
