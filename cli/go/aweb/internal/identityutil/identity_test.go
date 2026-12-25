package identityutil

import "testing"

func TestHandleFromAddressUsesLastSegment(t *testing.T) {
	t.Parallel()

	if got := HandleFromAddress("example.com/team/monitor"); got != "monitor" {
		t.Fatalf("got %q", got)
	}
	if got := HandleFromAddress("example.com~monitor"); got != "monitor" {
		t.Fatalf("got %q", got)
	}
	if got := HandleFromAddress("did:aw:monitor"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestMatchesSelfByIDElseByKeyElseByName(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		alias, stableID, did string
		want                 bool
	}{
		"the permanent ID":           {alias: "other", stableID: "did:aw:self", did: "did:key:rotated", want: true},
		"the key":                    {alias: "other", did: "did:key:self", want: true},
		"the name of another key":    {alias: "monitor", did: "did:key:other"},
		"the name of another ID":     {alias: "monitor", stableID: "did:aw:other"},
		"the name, with neither":     {alias: "monitor", want: true},
		"another name, with neither": {alias: "other"},
	} {
		if got := MatchesSelf(c.alias, c.stableID, c.did, "monitor", "did:aw:self", "did:key:self"); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if MatchesSelf("other", "", "", "monitor", "", "") {
		t.Error("a participant with no ID matches an identity with no ID")
	}
}
