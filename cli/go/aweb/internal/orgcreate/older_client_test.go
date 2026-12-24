package orgcreate

import (
	"encoding/json"
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

func TestAnOlderClientReadsAFounderHome(t *testing.T) {
	olderclient.CheckKeys(t, "founder.json", state{})
	// The one member they refuse is written only for a founding with --holder.
	for holder, written := range map[string]bool{"": false, "https://holder.example.com": true} {
		raw, err := json.Marshal(state{Domain: "example.com", Holder: holder})
		if err != nil {
			t.Fatal(err)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil {
			t.Fatal(err)
		}
		if _, ok := members["holder_url"]; ok != written {
			t.Errorf("a founding with holder %q writes holder_url: %v, want %v", holder, ok, written)
		}
	}
}
