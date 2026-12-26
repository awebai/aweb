package founderauth

import (
	"bytes"
	"testing"
	"time"
)

// Everybody who is asked for a code is told what to do when none comes, and
// from when the service would make another: never earlier than that.
func TestTheCodeQuestionInWords(t *testing.T) {
	zone := time.Local
	time.Local = time.FixedZone("test", -7*3600)
	t.Cleanup(func() { time.Local = zone })
	now := time.Date(2026, 12, 26, 15, 31, 10, 0, time.Local)
	for _, c := range []struct {
		resumed bool
		ends    string
		want    string
	}{
		{false, "2026-12-26T22:41:10Z", "Check bea@example.test for your sign-in code.\nIf no code arrives, check your spam folder and wait a few minutes.\nTo request another code, run this command again after 3:42 p.m.\n"},
		{true, "2026-12-26T22:41:00Z", "You're continuing your earlier sign-in for bea@example.test. No new code was requested.\nIf no code arrives, check your spam folder and wait a few minutes.\nTo request another code, run this command again after 3:41 p.m.\n"},
		{false, "2026-12-27T07:04:30Z", "Check bea@example.test for your sign-in code.\nIf no code arrives, check your spam folder and wait a few minutes.\nTo request another code, run this command again after 12:05 a.m. on Sunday, December 27.\n"},
	} {
		var shown bytes.Buffer
		p := &Profile{options: Options{Show: &shown}, state: &state{}}
		p.state.Address, p.state.AttemptExpires = "bea@example.test", c.ends
		if err := p.showCode(c.resumed, now); err != nil || shown.String() != c.want {
			t.Errorf("until %s: %q, %v", c.ends, shown.String(), err)
		}
	}
}
