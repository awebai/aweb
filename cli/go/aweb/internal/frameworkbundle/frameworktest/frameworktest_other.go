//go:build !unix

package frameworktest

import (
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

const unsupported = "the framework bundle proof is defined for unix file systems only"

// Dir skips: see frameworktest.go.
func Dir(t *testing.T) string { t.Skip(unsupported); return "" }

// Write skips: see frameworktest.go.
func Write(t *testing.T, oats string) frameworkbundle.Framework {
	t.Skip(unsupported)
	return frameworkbundle.Framework{}
}

// Launcher skips: see frameworktest.go.
func Launcher(t *testing.T, oats string) string { t.Skip(unsupported); return "" }

// WriteLauncher skips: see frameworktest.go.
func WriteLauncher(t *testing.T, dir, launcher string) frameworkbundle.Framework {
	t.Skip(unsupported)
	return frameworkbundle.Framework{}
}

// Node skips: see frameworktest.go.
func Node(t *testing.T, dir string) string { t.Skip(unsupported); return "" }
