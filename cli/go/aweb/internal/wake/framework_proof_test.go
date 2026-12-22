package wake

import (
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// A start refused because its interpreter is gone, as a version manager's
// removed version leaves it, names the one command that repairs it: the
// person installs the service again with the Node.js they want first on
// PATH (aweb-aeih). Reinstalling aweb would not help. A refused bundle
// still says to reinstall from the matching release.
func TestAStartRefusedForItsInterpreterNamesTheRepair(t *testing.T) {
	for _, phase := range []string{PhaseManagedStart, PhaseWorkerStart} {
		node := ProofRefusal(phase, &frameworkbundle.Refusal{Step: frameworkbundle.StepInterpreter, Detail: "the interpreter /home/person/.nvm/versions/node/v22.13.0/bin/node does not exist"}).Error()
		if !strings.Contains(node, "run `aweb wake service install` in your own terminal with the Node.js you want first on PATH") || strings.Contains(node, "matching release") {
			t.Fatalf("%s, interpreter: %s", phase, node)
		}
		bundle := ProofRefusal(phase, &frameworkbundle.Refusal{Step: frameworkbundle.StepDigest, Detail: "the bundle changed"}).Error()
		if !strings.HasSuffix(bundle, "reinstall the owned wake service from the matching release") {
			t.Fatalf("%s, bundle: %s", phase, bundle)
		}
	}
}
