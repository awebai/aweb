package orgcreate

import (
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

func TestAnOlderClientReadsAFounderHome(t *testing.T) {
	olderclient.CheckKeys(t, "founder.json", state{})
}
