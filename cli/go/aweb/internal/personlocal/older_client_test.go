package personlocal

import (
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

func TestAnOlderClientReadsTheSelectedPerson(t *testing.T) {
	olderclient.CheckKeys(t, "selected person", Selection{})
}
