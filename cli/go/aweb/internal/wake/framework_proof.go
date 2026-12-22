package wake

import (
	"errors"
	"fmt"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// CodeServicePath is the code of a framework proof that failed at a start
// (docs/design/aweb-cli.md section 2.8.1, The proof).
const CodeServicePath = "wake_service_path"

// The starts a framework proof precedes.
const (
	PhaseManagedStart = "managed_start"
	PhaseWorkerStart  = "worker_start"
)

// RepairInterpreter is what a start refused for its interpreter tells the
// person: the Node.js is the machine's, as a version manager's removed
// version leaves it, so installing the service again with the one they want
// first on PATH repairs it, and reinstalling aweb would not (aweb-aeih).
const RepairInterpreter = "run `aweb wake service install` in your own terminal with the Node.js you want first on PATH"

// ProofRefusal is a failed framework proof at a start of phase: it names the
// failed step and what repairs it. A refused interpreter is repaired by
// RepairInterpreter; anything else, by reinstalling from the matching release.
func ProofRefusal(phase string, err error) error {
	var refused *frameworkbundle.Refusal
	if errors.As(err, &refused) && refused.Step == frameworkbundle.StepInterpreter {
		return fmt.Errorf("%s at %s: %w; %s", CodeServicePath, phase, err, RepairInterpreter)
	}
	return fmt.Errorf("%s at %s: %w; reinstall the owned wake service from the matching release", CodeServicePath, phase, err)
}
