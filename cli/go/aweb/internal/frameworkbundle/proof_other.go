//go:build !unix

package frameworkbundle

// Verify refuses: the ownership and permission rule the proof applies is
// defined for unix file systems only.
func Verify(binding Binding, launcher string) (Proof, error) {
	if err := binding.Check(); err != nil {
		return Proof{}, err
	}
	return Proof{}, refuse(StepLayout, "the framework bundle proof is not supported on this platform")
}

// Digest refuses for the same reason as Verify.
func Digest(root string) (string, error) {
	return "", refuse(StepOwnership, "the framework bundle proof is not supported on this platform")
}

// CheckNode refuses for the same reason as Verify.
func CheckNode(path string) (Interpreter, error) {
	return Interpreter{}, refuse(StepInterpreter, "the host interpreter check is not supported on this platform")
}
