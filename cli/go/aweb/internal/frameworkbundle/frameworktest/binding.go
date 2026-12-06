package frameworktest

import (
	"strings"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// Binding is a well-formed release binding of digest.
func Binding(digest string) frameworkbundle.Binding {
	return frameworkbundle.Binding{
		SourceRevision:   strings.Repeat("a", 40),
		SourceTree:       strings.Repeat("b", 40),
		ComponentVersion: "1.32.0",
		BundleSHA256:     digest,
	}
}
