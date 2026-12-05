//go:build unix

package frameworkbundle

import (
	"path/filepath"
	"strings"
	"testing"
)

// provable is a bound bundle from the vector tree and an admissible
// interpreter, each in its own canonical directory.
func provable(t *testing.T) Framework {
	t.Helper()
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	return Framework{
		Binding:  validBinding(vector.Expected),
		Launcher: filepath.Join(root, LauncherName),
		Node:     fakeNode(t, canonicalTempDir(t), "v22.13.0"),
	}
}

func TestProveAdmitsTheBoundBundleAndInterpreter(t *testing.T) {
	framework := provable(t)
	proof, node, err := framework.Prove()
	if err != nil {
		t.Fatal(err)
	}
	if proof.Launcher != framework.Launcher || proof.Digest != framework.Binding.BundleSHA256 {
		t.Fatalf("proof %+v", proof)
	}
	if node.Path != framework.Node || node.Version != "22.13.0" {
		t.Fatalf("interpreter %+v", node)
	}
}

// The bundle is proved first: with both failing, the bundle's step is the
// one reported, and an interpreter is never probed for a bundle that fails.
func TestProveRefusesTheBundleBeforeTheInterpreter(t *testing.T) {
	framework := provable(t)
	framework.Binding.BundleSHA256 = "sha256-" + strings.Repeat("0", 64)
	framework.Node = "node"
	_, _, err := framework.Prove()
	wantRefusal(t, err, StepDigest, "does not equal the bound")
}

func TestProveRefusesAnUnusableInterpreterForAGoodBundle(t *testing.T) {
	framework := provable(t)
	framework.Node = "node"
	_, _, err := framework.Prove()
	wantRefusal(t, err, StepInterpreter, "is not an absolute path")
}

func TestProveRefusesAFrameworkWithNoBinding(t *testing.T) {
	framework := provable(t)
	framework.Binding = Binding{}
	_, _, err := framework.Prove()
	wantRefusal(t, err, StepBinding, "")
}
