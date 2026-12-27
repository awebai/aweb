package wake

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// answersAttention is what a stand-in framework that takes every other command
// for input answers to an agent's claim (SetAttention).
const answersAttention = "if [ \"$1\" = instance ]; then printf '{\"schemaVersion\":1,\"ok\":true,\"result\":{}}\\n'; exit 0; fi\n"

type recordedClaims struct {
	said []string
	fail int
}

func (c *recordedClaims) SetAttention(_ context.Context, home, message string) error {
	c.said = append(c.said, home+": "+message)
	if c.fail--; c.fail >= 0 {
		return errors.New("no answer")
	}
	return nil
}

// An agent whose stream stays away, or is refused, says so in its home with the
// reason, once; and takes it back when the stream is open.
func TestAnAgentTheServiceListensForSaysThatItCannotHear(t *testing.T) {
	now, claims := time.Unix(1_000, 0), &recordedClaims{}
	ears := newHearing(claims, func(string, ...any) {}, func() time.Time { return now })
	row := func(phase, cause string) InstanceStatus {
		return InstanceStatus{Home: "/h", ReceiveIdentities: []ReceiveIdentityStatus{{StreamAdmitted: true, StreamPhase: phase, StreamCause: cause}}}
	}
	look := func(after time.Duration, row InstanceStatus) []string {
		now = now.Add(after)
		before := len(claims.said)
		ears.look(context.Background(), []InstanceStatus{row})
		ears.busy <- struct{}{}
		<-ears.busy
		return claims.said[before:]
	}
	live, away := row(string(StreamLive), ""), row(string(StreamRetrying), "silence")
	inactive := away
	inactive.Phase = PhaseInactive
	for i, step := range []struct {
		after time.Duration
		row   InstanceStatus
		want  []string
	}{
		{0, live, []string{"/h: "}}, // What an earlier service left goes.
		{time.Second, live, nil},
		{time.Second, away, nil},
		{deafAfter - time.Second, away, nil},
		{time.Second, live, nil},
		{time.Second, away, nil},
		{deafAfter, away, []string{"/h: It cannot hear its mail: silence"}},
		{time.Minute, away, nil},
		{time.Second, live, []string{"/h: "}},
		{time.Second, row(string(StreamRefused), "403"), []string{"/h: It cannot hear its mail: 403"}},
		{time.Second, inactive, nil},
		{time.Second, live, []string{"/h: "}},
	} {
		if got := look(step.after, step.row); !slices.Equal(got, step.want) {
			t.Fatalf("step %d: said %q, want %q", i, got, step.want)
		}
	}
	claims.fail = 1
	refused := row(string(StreamRefused), "403")
	if first, soon, later := look(time.Second, refused), look(hearingRetry-time.Second, refused), look(time.Second, refused); len(first) != 1 || len(soon) != 0 || len(later) != 1 {
		t.Fatalf("a call that failed: %q, then %q, then %q", first, soon, later)
	}
	if text := attentionText("a\x1b[2Jb\nc\u202e " + strings.Repeat("é", 500)); len([]rune(text)) != 200 || strings.ContainsAny(text, "\x1b\n\u202e") {
		t.Fatalf("not one clean line: %q", text)
	}
}
