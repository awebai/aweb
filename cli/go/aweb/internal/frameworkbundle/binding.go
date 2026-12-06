package frameworkbundle

import (
	"fmt"
	"regexp"
	"strings"
)

// LauncherName is the bundle's launcher, at the bundle root.
const LauncherName = "aweb-framework"

// The steps of the proof, in order. A refusal names the step that failed.
const (
	StepBinding   = "binding"
	StepLayout    = "layout"
	StepShape     = "shape"
	StepOwnership = "ownership"
	StepDigest    = "digest"
	// StepInterpreter is the host Node check, which runs before the bundle is
	// used for a launch.
	StepInterpreter = "interpreter"
)

// Refusal is a failed proof. Callers report it with wake_service_path.
type Refusal struct {
	Step   string
	Detail string
	// Reason is the framework's own code for the failure, when it has one:
	// E_NODE_UNSUPPORTED for an interpreter outside SupportedNode.
	Reason string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("the framework bundle failed its proof at step %s: %s", r.Step, r.Detail)
}

func refuse(step, format string, args ...any) *Refusal {
	return &Refusal{Step: step, Detail: fmt.Sprintf(format, args...)}
}

// Binding is the expected framework identity a release stamps into the
// executable's own metadata. It is the only source of the expected digest.
type Binding struct {
	SourceRevision   string // framework.source_revision
	SourceTree       string // framework.source_tree
	ComponentVersion string // framework.component_version
	BundleSHA256     string // framework.bundle_sha256
}

var (
	gitObjectID  = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	bundleDigest = regexp.MustCompile(`^sha256-[0-9a-f]{64}$`)
)

// Check refuses an empty or malformed field: such an executable carries no
// release binding.
func (b Binding) Check() error {
	if !gitObjectID.MatchString(b.SourceRevision) {
		return refuse(StepBinding, "the executable carries no release binding: framework.source_revision %q is not a full lowercase Git commit id", b.SourceRevision)
	}
	if !gitObjectID.MatchString(b.SourceTree) {
		return refuse(StepBinding, "the executable carries no release binding: framework.source_tree %q is not a full lowercase Git tree id", b.SourceTree)
	}
	if b.ComponentVersion == "" || strings.TrimSpace(b.ComponentVersion) != b.ComponentVersion {
		return refuse(StepBinding, "the executable carries no release binding: framework.component_version %q is empty or padded", b.ComponentVersion)
	}
	if !bundleDigest.MatchString(b.BundleSHA256) {
		return refuse(StepBinding, "the executable carries no release binding: framework.bundle_sha256 %q is not sha256- and 64 lowercase hexadecimal digits", b.BundleSHA256)
	}
	return nil
}

// Proof is a launcher whose bundle passed every step.
type Proof struct {
	Launcher string // the launcher's absolute canonical path
	Root     string // the bundle root, the launcher's directory
	Digest   string // the verified framework.bundle_sha256
}
