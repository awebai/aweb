package frameworkbundle

// Framework is the release's bound framework: the binding its executable
// carries, the launcher of the bundle it runs and the pinned host interpreter
// that runs it.
type Framework struct {
	Binding  Binding
	Launcher string // ABS_FRAMEWORK
	Node     string // ABS_NODE
}

// Prove verifies the bundle against the binding and then rechecks the
// interpreter, as each managed start and each worker start must before the
// launcher runs (docs/design/aweb-cli.md section 2.8.1, The proof and The
// host interpreter).
func (f Framework) Prove() (Proof, Interpreter, error) {
	proof, err := Verify(f.Binding, f.Launcher)
	if err != nil {
		return Proof{}, Interpreter{}, err
	}
	node, err := CheckNode(f.Node)
	if err != nil {
		return Proof{}, Interpreter{}, err
	}
	return proof, node, nil
}
