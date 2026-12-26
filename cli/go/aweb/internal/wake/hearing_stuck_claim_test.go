package wake

import (
	"context"
	"errors"
	"testing"
	"time"
)

type lateClaims struct {
	home string
	n    int
}

func (c *lateClaims) SetAttention(_ context.Context, _, message string) error {
	c.n++
	c.home = message
	if c.n == 2 { // written, and the answer came too late
		return errors.New("timed out")
	}
	return nil
}

func TestAClaimWrittenByACallThatTimedOutGoes(t *testing.T) {
	now, claims := time.Unix(1000, 0), &lateClaims{}
	ears := newHearing(claims, func(string, ...any) {}, func() time.Time { return now })
	look := func(after time.Duration, phase string) {
		now = now.Add(after)
		ears.look(context.Background(), []InstanceStatus{{Home: "/h", ReceiveIdentities: []ReceiveIdentityStatus{{StreamAdmitted: true, StreamPhase: phase}}}})
		ears.busy <- struct{}{}
		<-ears.busy
	}
	look(0, string(StreamLive))
	look(time.Second, string(StreamRetrying))
	look(deafAfter, string(StreamRetrying))
	look(time.Second, string(StreamLive))
	look(time.Hour, string(StreamLive))
	if claims.home != "" {
		t.Fatalf("an hour after the stream is open the home still says %q", claims.home)
	}
}
