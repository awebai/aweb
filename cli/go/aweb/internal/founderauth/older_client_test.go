package founderauth

import (
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

// No client refuses a name in a person's homes, only a member of their files.
func TestAnOlderClientReadsASignIn(t *testing.T) {
	olderclient.CheckKeys(t, "login.json", state{})
}
