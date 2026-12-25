package awid

import (
	"testing"
	"time"
)

// Who stood for a message when it was received, by the fixtures that the
// readers of the current state share (docs/vectors/id-certificates-v1.json).
func TestTheSenderOfAReceivedMessageIsJudgedAsOfItsReceipt(t *testing.T) {
	const (
		alice = "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"
		bob   = "did:aw:2e2SPDJNyxg5Dt6EFJX3Tcn8Tauj"
		agent = "did:aw:44aKNQyvo1xh8rv6TfdfzjTn6nRp"
	)
	at := func(clock string) time.Time {
		received, err := time.Parse(time.RFC3339, "2026-10-26T"+clock+"Z")
		if err != nil {
			t.Fatal(err)
		}
		return received
	}
	for _, c := range []struct {
		what, status, id, received string
		refusal                    IDRefusal
		ended                      string
	}{
		{"nobody ended", "normal", agent, "00:10:00", "", ""},
		{"the agent ended after it", "agent-directly-revoked", agent, "00:19:59", "", "00:20:00"},
		{"the agent ended at it", "agent-directly-revoked", agent, "00:20:00", IDRefusalRevoked, ""},
		{"the agent ended before it", "agent-directly-revoked", agent, "00:25:00", IDRefusalRevoked, ""},
		{"the person of the agent ended after it", "alice-revoked-now", agent, "00:19:59", "", "00:20:00"},
		{"the person of the agent ended before it", "alice-revoked-now", agent, "00:20:01", IDRefusalRevoked, ""},
		{"an end set back in time", "alice-compromise", alice, "00:02:30", IDRefusalRevoked, ""},
		{"who invited a person ended later", "alice-revoked-now", bob, "00:25:00", "", ""},
		{"a person admitted after the end of who invited them", "alice-compromise", bob, "00:25:00", IDRefusalRevoked, ""},
		{"the same, a message from before that end", "alice-compromise", bob, "00:01:30", IDRefusalRevoked, ""},
		{"a person admitted at that end", "alice-cutoff-equals-bob", bob, "00:10:00", IDRefusalRevoked, ""},
		{"the root was replaced after it", "root-replaced", agent, "00:09:59", "", "00:10:00"},
		{"the root was replaced before it", "root-replaced", agent, "00:10:00", IDRefusalRootReplaced, ""},
		{"a person under a replaced root", "root-replaced", bob, "00:05:00", "", "00:10:00"},
		{"an agent that has another parent now", "agent-reparented", agent, "00:05:00", "", ""},
		{"an agent that was moved from a person who ended", "lost-human-replaced", agent, "00:05:00", "", ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			evidence := fixtureEvidence(t, c.status, nil)
			key := ""
			for _, row := range evidence.Status["identities"].([]any) {
				if row := row.(map[string]any); row["id"] == c.id {
					history := row["key_history"].([]any)
					key = history[len(history)-1].(map[string]any)["entry"].(map[string]any)["new_did_key"].(string)
				}
			}
			subject := IDChainSubject{ID: c.id, DIDKey: key}
			verdict := CheckIDAsReceived(subject, evidence, "example.com", at(c.received))
			ended := ""
			if !verdict.EndedAt.IsZero() {
				ended = verdict.EndedAt.Format("15:04:05")
			}
			if verdict.Refusal != c.refusal || ended != c.ended || (c.refusal == "") != (verdict.IdentityValid != nil && *verdict.IdentityValid) {
				t.Errorf("refusal %q, ended %q; want %q, %q (%s)", verdict.Refusal, ended, c.refusal, c.ended, verdict.Diagnostic())
			}
		})
	}
}
