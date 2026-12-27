package awid

import (
	"slices"
	"testing"
)

// The service lists a conversation's addresses without the empty ones
// (aweb-aegn.22): a shorter address list does not pair with the DIDs by
// position, and the caller's address beside another participant's DID must
// not remove that participant.
func TestOtherConversationParticipantsDoesNotPairListsOfDifferentLength(t *testing.T) {
	const founder, self = "did:aw:founder", "did:aw:self"
	for name, c := range map[string]struct {
		dids, addresses         []string
		wantDIDs, wantAddresses []string
	}{
		"only the caller has an address": {[]string{founder, self}, []string{"people.example/self"}, []string{founder}, nil},
		"only the other has an address":  {[]string{founder, self}, []string{"acme.example/founder"}, []string{founder}, []string{"acme.example/founder"}},
		"both have one, by position":     {[]string{founder, self}, []string{"acme.example/founder", "people.example/self"}, []string{founder}, []string{"acme.example/founder"}},
		"neither has one":                {[]string{founder, self}, nil, []string{founder}, nil},
	} {
		dids, addresses := OtherConversationParticipants(c.dids, c.addresses, self, "did:key:z6MkSelf", "people.example/self")
		if !slices.Equal(dids, c.wantDIDs) || !slices.Equal(addresses, c.wantAddresses) {
			t.Errorf("%s: others %v %v, want %v %v", name, dids, addresses, c.wantDIDs, c.wantAddresses)
		}
	}
}
