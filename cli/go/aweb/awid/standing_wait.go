package awid

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// standingMaxWaits bounds the times one request waits for a service that
	// cannot check its caller yet, and standingWaitMost each of them.
	standingMaxWaits = 6
	standingWaitMost = 10 * time.Second
)

// waitForStandingCheck reports whether a request that the service refused with
// standing_unavailable is to be made again, once it has waited the time that
// the service asked for. A service that has just started, or has not met the
// caller's registry for a while, reads that registry's feed first and refuses
// until it has. It refuses so before it does anything with the request, so any
// request may be made again. It never waits past ctx's deadline.
func waitForStandingCheck(ctx context.Context, resp *http.Response, waits int) (bool, error) {
	if resp.StatusCode != http.StatusServiceUnavailable || waits >= standingMaxWaits {
		return false, nil
	}
	seconds, err := strconv.ParseUint(strings.TrimSpace(resp.Header.Get("Retry-After")), 10, 16)
	wait := time.Duration(seconds) * time.Second
	if err != nil || wait > standingWaitMost {
		return false, nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
		return false, nil
	}
	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	var refusal struct {
		Detail struct {
			Code string `json:"code"`
		} `json:"detail"`
	}
	if json.Unmarshal(data, &refusal) != nil || refusal.Detail.Code != "standing_unavailable" {
		return false, nil
	}
	if waits == 0 {
		fmt.Fprintln(os.Stderr, "The service cannot check your ID yet; waiting.")
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-timer.C:
		return true, nil
	}
}
