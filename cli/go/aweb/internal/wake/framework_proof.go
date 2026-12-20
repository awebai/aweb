package wake

import "fmt"

// CodeServicePath is the code of a framework proof that failed at a start
// (docs/design/aweb-cli.md section 2.8.1, The proof).
const CodeServicePath = "wake_service_path"

// The starts a framework proof precedes.
const (
	PhaseManagedStart = "managed_start"
	PhaseWorkerStart  = "worker_start"
)

// ProofRefusal is a failed framework proof at a start of phase: it names the
// failed step and tells the operator to reinstall from the matching release.
func ProofRefusal(phase string, err error) error {
	return fmt.Errorf("%s at %s: %w; reinstall the owned wake service from the matching release", CodeServicePath, phase, err)
}
