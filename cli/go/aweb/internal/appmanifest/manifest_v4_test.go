package appmanifest

import "testing"

// An identity tool is interpreted with auth "identity", which the
// dispatcher signs with the identity-only envelope; the version 4 boundary
// itself is the shared vectors' (v4_vectors_test.go).
func TestInterpretAnIdentityTool(t *testing.T) {
	vectors := loadV4Vectors(t)
	resolved, err := Load(mutatedManifest(t, vectors.BaseManifests["v4"], nil), nil)
	if err != nil {
		t.Fatalf("Load: %v (%s)", err, ErrorCode(err))
	}
	for verb, want := range map[string]string{"invite": "identity", "team-list": "team-cert"} {
		spec, err := Interpret(InterpretRequest{Manifest: resolved.Manifest, Verb: verb})
		if err != nil || spec.Auth != want {
			t.Fatalf("%s interpreted %+v, %v; want auth %s", verb, spec, err, want)
		}
	}
}
