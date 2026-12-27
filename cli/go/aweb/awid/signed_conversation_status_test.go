package awid

import "testing"

// A signed payload is Verified for the conversation its message is read in
// only when it names that conversation, or when neither names one. Found
// insecure (the fork team's report e0e32966 of 24 Dec, S1): with no
// conversation asked, a payload that names one counted as Verified.
func TestSignedPayloadConversationStatus(t *testing.T) {
	for _, c := range []struct {
		name, payload, asked string
		want                 VerificationStatus
	}{
		{"names the asked conversation", `{"conversation_id":"a"}`, "a", Verified},
		{"names another conversation", `{"conversation_id":"b"}`, "a", Failed},
		{"names none, one is asked", `{}`, "a", VerifiedLegacy},
		{"names none, none is asked", `{}`, "", Verified},
		{"names one, none is asked", `{"conversation_id":"b"}`, "", Failed},
		{"is no object", `[]`, "", Failed},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := SignedPayloadConversationStatus(c.payload, c.asked); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
