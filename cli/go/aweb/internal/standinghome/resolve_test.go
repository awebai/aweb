package standinghome

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// canonicalTempDir resolves the platform's ambient temp symlinks (macOS
// /var -> /private/var) so expected roots compare with resolved ones.
func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeStandingHome(t *testing.T, root string) string {
	t.Helper()
	if err := WriteMarker(root); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	return root
}

func makeFrozenHome(t *testing.T, root string) string {
	t.Helper()
	writeFile(t, filepath.Join(root, "signing.key"), "frozen key")
	writeFile(t, filepath.Join(root, "identity.yaml"), "did: did:key:z6Mk\n")
	return root
}

// isolate clears both selectors so a test sees only what it sets.
func isolate(t *testing.T) {
	t.Helper()
	unsetenv(t, EnvVar)
	unsetenv(t, "AWEB_IDENTITY_HOME")
}

// unsetenv removes name for the test and restores it afterwards. An empty
// value is a selection of its own, so clearing must unset.
func unsetenv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

func ptr(s string) *string { return &s }

func TestResolvePrecedence(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	flagHome := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "flag-home"))
	envHome := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "env-home"))
	defaultHome := makeStandingHome(t, filepath.Join(work, DefaultDirName))

	t.Setenv(EnvVar, envHome)
	got, err := Resolve(work, &flagHome)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != flagHome || got.Source != SourceFlag || got.State != StateStanding {
		t.Fatalf("flag: got %+v", got)
	}

	got, err = Resolve(work, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != envHome || got.Source != SourceEnvironment || got.State != StateStanding {
		t.Fatalf("environment: got %+v", got)
	}

	unsetenv(t, EnvVar)
	got, err = Resolve(work, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != defaultHome || got.Source != SourceDefault || got.State != StateStanding {
		t.Fatalf("default: got %+v", got)
	}
}

// In the directory of an agent that was started there, its ID is the default;
// a home of the directory's own comes first. Naming that directory itself says
// where the ID is, and nothing of the links that every such directory has.
func TestResolveFindsTheAgentOfItsDirectory(t *testing.T) {
	isolate(t)
	unsetenv(t, EnvVar)
	work := canonicalTempDir(t)
	seat := makeStandingHome(t, filepath.Join(work, SeatDirName))
	if err := os.WriteFile(filepath.Join(work, "AGENTS.md"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("AGENTS.md", filepath.Join(work, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	if got, err := Resolve(work, nil); err != nil || got.Root != seat || got.Source != SourceAgentDirectory || got.State != StateStanding {
		t.Fatalf("in the agent's directory: %+v, %v", got, err)
	}
	if _, err := Resolve(work, &work); err == nil || !strings.Contains(err.Error(), "its "+SeatDirName) || strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("naming the agent's directory: %v", err)
	}
	own := makeStandingHome(t, filepath.Join(work, DefaultDirName))
	if got, err := Resolve(work, nil); err != nil || got.Root != own {
		t.Fatalf("beside a home of its own: %+v, %v", got, err)
	}
}

func TestResolveRefusesTheDefaultBesideAFrozenSelector(t *testing.T) {
	for _, selector := range []string{awconfig.IdentityHomeEnv, ".aw"} {
		t.Run(selector, func(t *testing.T) {
			isolate(t)
			work := canonicalTempDir(t)
			standing := makeStandingHome(t, filepath.Join(work, DefaultDirName))
			if selector == awconfig.IdentityHomeEnv {
				t.Setenv(selector, "")
			} else {
				makeFrozenHome(t, filepath.Join(work, selector))
			}

			_, err := Resolve(work, nil)
			var refusal *NotStandingError
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Error(), selector) {
				t.Fatalf("want refusal naming %s, got %v", selector, err)
			}

			got, err := Resolve(work, &standing)
			if err != nil || got.Root != standing || got.Source != SourceFlag {
				t.Fatalf("explicit selection: got %+v, %v", got, err)
			}
			t.Setenv(EnvVar, standing)
			got, err = Resolve(work, nil)
			if err != nil || got.Root != standing || got.Source != SourceEnvironment {
				t.Fatalf("environment selection: got %+v, %v", got, err)
			}
		})
	}
}

func TestResolveFreshHomes(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	absent := filepath.Join(canonicalTempDir(t), "absent")
	empty := filepath.Join(canonicalTempDir(t), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{absent, empty} {
		got, err := Resolve(work, &root)
		if err != nil {
			t.Fatalf("%s: %v", root, err)
		}
		if got.Root != root || got.State != StateFresh {
			t.Fatalf("%s: got %+v", root, got)
		}
	}
}

func TestResolveRefusesHomesThatAreNotStanding(t *testing.T) {
	isolate(t)
	frozen := makeFrozenHome(t, filepath.Join(canonicalTempDir(t), "frozen"))

	mixed := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "mixed"))
	writeFile(t, filepath.Join(mixed, "identity.json"), "{}")

	linkTarget := makeFrozenHome(t, filepath.Join(canonicalTempDir(t), "link-target"))
	linkedHome := filepath.Join(canonicalTempDir(t), "linked-home")
	if err := os.Symlink(linkTarget, linkedHome); err != nil {
		t.Fatal(err)
	}

	linkedEntry := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "linked-entry"))
	if err := os.Symlink(filepath.Join(linkTarget, "signing.key"), filepath.Join(linkedEntry, "id-chain.json")); err != nil {
		t.Fatal(err)
	}

	linkedDir := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "linked-dir"))
	if err := os.Symlink(canonicalTempDir(t), filepath.Join(linkedDir, "id-issuance")); err != nil {
		t.Fatal(err)
	}

	unrecognized := filepath.Join(canonicalTempDir(t), "unrecognized")
	writeFile(t, filepath.Join(unrecognized, "notes.txt"), "partial")

	malformed := filepath.Join(canonicalTempDir(t), "malformed")
	writeFile(t, filepath.Join(malformed, MarkerFile), `{"type":"aweb-standing-home","version":2}`)

	for _, tc := range []struct {
		name   string
		root   string
		reason Reason
	}{
		{"frozen", frozen, ReasonUnrecognized},
		{"mixed", mixed, ReasonMixed},
		{"linked home", linkedHome, ReasonLinked},
		{"linked entry", linkedEntry, ReasonLinked},
		{"linked record directory", linkedDir, ReasonLinked},
		{"unrecognized partial", unrecognized, ReasonUnrecognized},
		{"malformed marker", malformed, ReasonUnrecognized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, selector := range []string{"flag", "environment", "default"} {
				work := canonicalTempDir(t)
				var explicit *string
				unsetenv(t, EnvVar)
				switch selector {
				case "flag":
					explicit = ptr(tc.root)
				case "environment":
					t.Setenv(EnvVar, tc.root)
				case "default":
					if err := os.Symlink(tc.root, filepath.Join(work, DefaultDirName)); err != nil {
						t.Fatal(err)
					}
				}
				_, err := Resolve(work, explicit)
				var refusal *NotStandingError
				if !errors.As(err, &refusal) {
					t.Fatalf("%s: want NotStandingError, got %v", selector, err)
				}
				wantReason := tc.reason
				if selector == "default" {
					// The default path is itself a link to the home under test.
					wantReason = ReasonLinked
				}
				if refusal.Reason != wantReason {
					t.Fatalf("%s: reason %q, want %q", selector, refusal.Reason, wantReason)
				}
			}
		})
	}
}

func TestResolveRefusesFrozenDefaultInPlace(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	makeFrozenHome(t, filepath.Join(work, DefaultDirName))
	_, err := Resolve(work, nil)
	var refusal *NotStandingError
	if !errors.As(err, &refusal) || refusal.Reason != ReasonUnrecognized {
		t.Fatalf("want frozen refusal, got %v", err)
	}
}

func TestResolveUnusableSelectionHasNoFallback(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	// A usable default exists, so any fallback would be visible.
	makeStandingHome(t, filepath.Join(work, DefaultDirName))
	regularFile := filepath.Join(canonicalTempDir(t), "file")
	writeFile(t, regularFile, "not a directory")

	envHome := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "env-home"))
	for _, tc := range []struct {
		name     string
		explicit *string
		env      *string
	}{
		{"relative flag", ptr("relative/home"), nil},
		{"flag names a file", &regularFile, nil},
		{"empty flag beside a usable environment", ptr(""), &envHome},
		{"whitespace flag beside a usable environment", ptr("  "), &envHome},
		{"relative environment", nil, ptr("relative/home")},
		{"environment names a file", nil, &regularFile},
		{"empty environment", nil, ptr("")},
		{"whitespace environment", nil, ptr(" ")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetenv(t, EnvVar)
			if tc.env != nil {
				t.Setenv(EnvVar, *tc.env)
			}
			got, err := Resolve(work, tc.explicit)
			if err == nil {
				t.Fatalf("want an error, got %+v", got)
			}
			var refusal *NotStandingError
			if errors.As(err, &refusal) {
				t.Fatalf("an unusable selection is a usage error, not %v", err)
			}
		})
	}
}

func TestResolveKeepsARecognizedCreateAttempt(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "attempt"))
	writeFile(t, filepath.Join(root, CreateAttemptFile), `{}`)
	got, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatalf("a standing create attempt must resolve for resumption: %v", err)
	}
	if got.State != StateStanding || got.Root != root {
		t.Fatalf("got %+v", got)
	}
}

func TestResolveAcceptsEveryLayoutEntry(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	standing := makeStandingHome(t, filepath.Join(work, "standing"))
	unmarked := filepath.Join(work, "unmarked")
	for _, root := range []string{standing, unmarked} {
		writeSharedLayout(t, root)
	}

	got, err := Resolve(work, &standing)
	if err != nil || got.Root != standing || got.State != StateStanding {
		t.Fatalf("marked home: got %+v, %v", got, err)
	}
	var refusal *NotStandingError
	if _, err := Resolve(work, &unmarked); !errors.As(err, &refusal) || refusal.Reason != ReasonUnrecognized {
		t.Fatalf("same files without the marker: want refusal, got %v", err)
	}

	for _, name := range []string{"chain.json", "create.json", "service.json", "e2ee-keyring.json", "signing.ed25519"} {
		extra := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "extra"))
		writeFile(t, filepath.Join(extra, name), "{}")
		_, err := Resolve(work, &extra)
		if !errors.As(err, &refusal) || refusal.Reason != ReasonMixed {
			t.Fatalf("%s: want mixed refusal, got %v", name, err)
		}
	}
}

func writeSharedLayout(t *testing.T, root string) {
	t.Helper()
	identity := awconfig.WorktreeIdentity{
		DID:           "did:key:z6MkhWJkphy1P7xT5PY9reJBtZi4TTnaTZjuyA8RwMfYDart",
		Custody:       awid.CustodySelf,
		IdentityScope: awid.IdentityModeLocal,
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(root, "identity.yaml"), &identity); err != nil {
		t.Fatal(err)
	}
	workspace := awconfig.WorktreeWorkspace{
		AwebURL: "https://dashboard.example.test/api",
		Memberships: []awconfig.WorktreeMembership{{
			TeamID:   "pilot:example.test",
			CertPath: "team-certs/pilot.pem",
		}},
	}
	if err := awconfig.SaveWorktreeWorkspaceTo(filepath.Join(root, "workspace.yaml"), &workspace); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveEncryptionKeyStateTo(filepath.Join(root, "encryption.yaml"), &awconfig.EncryptionKeyState{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unaddressed-identity-create.json", "unaddressed-identity-create.json.lock", "signing.key", "teams.yaml", "id-chain.json", "app-approvals.json"} {
		writeFile(t, filepath.Join(root, name), "{}")
	}
	for _, dir := range []string{"requests", "invitations", "id-issuance", "team-certs", "encryption-keys", "plugins", "grants"} {
		writeFile(t, filepath.Join(root, dir, "entry.json"), "{}")
	}
}

func TestResolveKeepsAnAttemptWithOnlyItsKey(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "key-only"))
	writeFile(t, filepath.Join(root, "signing.key"), "key")
	got, err := Resolve(canonicalTempDir(t), &root)
	if err != nil || got.State != StateStanding {
		t.Fatalf("a create interrupted after its key must resolve for resumption: %+v, %v", got, err)
	}
}

func TestResolveKeepsExactPathBytes(t *testing.T) {
	isolate(t)
	base := canonicalTempDir(t)
	plain := makeStandingHome(t, filepath.Join(base, "home"))
	padded := makeStandingHome(t, filepath.Join(base, "home "))
	for _, want := range []string{plain, padded} {
		got, err := Resolve(canonicalTempDir(t), ptr(want))
		if err != nil {
			t.Fatal(err)
		}
		if got.Root != want {
			t.Fatalf("selected %q, resolved %q", want, got.Root)
		}
	}
	t.Setenv(EnvVar, padded)
	got, err := Resolve(canonicalTempDir(t), nil)
	if err != nil || got.Root != padded {
		t.Fatalf("environment %q resolved %+v, %v", padded, got, err)
	}
}

// The selection check stays at the home's own entries: record readers check
// the records they open, so a home's growing history is never walked here.
func TestResolveDoesNotReadRecordDirectories(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "bounded"))
	issuance := filepath.Join(root, "id-issuance")
	writeFile(t, filepath.Join(issuance, "entry.json"), "{}")
	if err := os.Chmod(issuance, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(issuance, 0o700) })
	got, err := Resolve(canonicalTempDir(t), &root)
	if err != nil || got.State != StateStanding {
		t.Fatalf("got %+v, %v", got, err)
	}
}

// A selection is used as the filesystem would traverse it. Cleaning first
// could drop a component before it is checked, so a path that is not already
// clean is refused rather than normalized.
func TestResolveRefusesAnUncleanSelection(t *testing.T) {
	isolate(t)
	base := canonicalTempDir(t)
	home := makeStandingHome(t, filepath.Join(base, "home"))
	elsewhere := canonicalTempDir(t)
	if err := os.Symlink(elsewhere, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	for _, selected := range []string{
		filepath.Join(base, "link") + "/../home",
		base + "/./home",
		base + "//home",
	} {
		if got, err := Resolve(canonicalTempDir(t), ptr(selected)); err == nil {
			t.Fatalf("%q resolved %+v", selected, got)
		}
		t.Setenv(EnvVar, selected)
		if got, err := Resolve(canonicalTempDir(t), nil); err == nil {
			t.Fatalf("environment %q resolved %+v", selected, got)
		}
		unsetenv(t, EnvVar)
	}
	got, err := Resolve(canonicalTempDir(t), ptr(home))
	if err != nil || got.Root != home {
		t.Fatalf("the clean path must resolve: %+v, %v", got, err)
	}
}

func TestResolveKeepsTheWorkingDirectoryBytes(t *testing.T) {
	isolate(t)
	base := canonicalTempDir(t)
	plain := filepath.Join(base, "w")
	padded := filepath.Join(base, "w ")
	makeStandingHome(t, filepath.Join(plain, DefaultDirName))
	makeStandingHome(t, filepath.Join(padded, DefaultDirName))
	for _, work := range []string{plain, padded} {
		got, err := Resolve(work, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(work, DefaultDirName); got.Root != want || got.Source != SourceDefault {
			t.Fatalf("from %q resolved %q, want %q", work, got.Root, want)
		}
	}
}

// A kill inside the shared atomic writer leaves its staging file beside the
// record. Only that exact name, as a regular file, is accepted.
func TestResolveAcceptsOnlyTheAtomicWritersStagingName(t *testing.T) {
	isolate(t)
	staged := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "staged"))
	writeFile(t, filepath.Join(staged, ".tmp.1234567890"), "partial")
	got, err := Resolve(canonicalTempDir(t), &staged)
	if err != nil || got.State != StateStanding {
		t.Fatalf("a staging leftover must not block the retry: %+v, %v", got, err)
	}
	for _, name := range []string{".tmp.", ".tmp.12a", ".tmp.123.json", "tmp.123", ".tmp.123 "} {
		home := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "near"))
		writeFile(t, filepath.Join(home, name), "x")
		var refusal *NotStandingError
		if _, err := Resolve(canonicalTempDir(t), &home); !errors.As(err, &refusal) || refusal.Reason != ReasonMixed {
			t.Fatalf("%q: want mixed refusal, got %v", name, err)
		}
	}
	dirHome := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "dir"))
	if err := os.Mkdir(filepath.Join(dirHome, ".tmp.42"), 0o700); err != nil {
		t.Fatal(err)
	}
	var refusal *NotStandingError
	if _, err := Resolve(canonicalTempDir(t), &dirHome); !errors.As(err, &refusal) || refusal.Reason != ReasonMixed {
		t.Fatalf("a staging-named directory: want mixed refusal, got %v", err)
	}
	linkHome := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "link"))
	if err := os.Symlink(canonicalTempDir(t), filepath.Join(linkHome, ".tmp.43")); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(canonicalTempDir(t), &linkHome); !errors.As(err, &refusal) || refusal.Reason != ReasonLinked {
		t.Fatalf("a staging-named link: want linked refusal, got %v", err)
	}
}

// A kill inside the very first write, the marker, leaves only staging files
// and no marker. That home is still fresh, so create can retry and clean it.
func TestResolveTreatsAPreMarkerInterruptionAsFresh(t *testing.T) {
	isolate(t)
	root := filepath.Join(canonicalTempDir(t), "pre-marker")
	writeFile(t, filepath.Join(root, ".tmp.987654321"), "partial marker")
	got, err := Resolve(canonicalTempDir(t), &root)
	if err != nil || got.State != StateFresh {
		t.Fatalf("a pre-marker interruption must resolve fresh: %+v, %v", got, err)
	}

	mixed := filepath.Join(canonicalTempDir(t), "pre-marker-mixed")
	writeFile(t, filepath.Join(mixed, ".tmp.1"), "partial")
	writeFile(t, filepath.Join(mixed, "notes.txt"), "other")
	var refusal *NotStandingError
	if _, err := Resolve(canonicalTempDir(t), &mixed); !errors.As(err, &refusal) || refusal.Reason != ReasonUnrecognized {
		t.Fatalf("staging beside another entry: want unrecognized, got %v", err)
	}

	frozen := makeFrozenHome(t, filepath.Join(canonicalTempDir(t), "pre-marker-frozen"))
	writeFile(t, filepath.Join(frozen, ".tmp.2"), "partial")
	if _, err := Resolve(canonicalTempDir(t), &frozen); !errors.As(err, &refusal) || refusal.Reason != ReasonUnrecognized {
		t.Fatalf("staging in an unmarked home: want unrecognized, got %v", err)
	}

	linked := filepath.Join(canonicalTempDir(t), "pre-marker-linked")
	if err := os.MkdirAll(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canonicalTempDir(t), filepath.Join(linked, ".tmp.3")); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(canonicalTempDir(t), &linked); !errors.As(err, &refusal) || refusal.Reason != ReasonLinked {
		t.Fatalf("a linked staging name: want linked, got %v", err)
	}

	dir := filepath.Join(canonicalTempDir(t), "pre-marker-dir")
	if err := os.MkdirAll(filepath.Join(dir, ".tmp.4"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(canonicalTempDir(t), &dir); !errors.As(err, &refusal) || refusal.Reason != ReasonUnrecognized {
		t.Fatalf("a staging-named directory: want unrecognized, got %v", err)
	}
}

// The marker is the home lock's target, so it is written exclusively once and
// never replaced.
func TestWriteMarkerIsExclusive(t *testing.T) {
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(filepath.Join(root, MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteMarker(root); err != nil {
		t.Fatalf("a second create on a marked home must converge: %v", err)
	}
	after, err := os.Stat(filepath.Join(root, MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the marker was replaced, so a held lock would name a stale file")
	}

	invalid := filepath.Join(canonicalTempDir(t), "invalid")
	writeFile(t, filepath.Join(invalid, MarkerFile), `{"type":"other"}`)
	if err := WriteMarker(invalid); err == nil {
		t.Fatal("an existing invalid marker must not be accepted or replaced")
	}
}

// A marker larger than the limit is refused, even when its first bytes are a
// valid marker.
func TestResolveRefusesAnOversizedMarker(t *testing.T) {
	isolate(t)
	valid := `{"type":"aweb-standing-home","version":1}`
	control := filepath.Join(canonicalTempDir(t), "control")
	writeFile(t, filepath.Join(control, MarkerFile), valid+"\n")
	if got, err := Resolve(canonicalTempDir(t), &control); err != nil || got.State != StateStanding {
		t.Fatalf("the valid marker must resolve: %+v, %v", got, err)
	}
	oversized := filepath.Join(canonicalTempDir(t), "oversized")
	padding := make([]byte, 2048)
	for i := range padding {
		padding[i] = ' '
	}
	writeFile(t, filepath.Join(oversized, MarkerFile), valid+string(padding)+"x")
	var refusal *NotStandingError
	if _, err := Resolve(canonicalTempDir(t), &oversized); !errors.As(err, &refusal) || refusal.Reason != ReasonUnrecognized {
		t.Fatalf("an oversized marker: want unrecognized refusal, got %v", err)
	}
	if err := WriteMarker(oversized); err == nil {
		t.Fatal("WriteMarker must refuse an oversized existing marker")
	}
}

// A marked home holding grant.yaml is a grant seat: the grant and its session
// key, in aw's file names, and nothing of the resident's.
func TestResolveRecognizesAGrantSeat(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	seat := makeStandingHome(t, filepath.Join(work, "seat"))
	writeFile(t, filepath.Join(seat, GrantFile), "version: 1\n")
	writeFile(t, filepath.Join(seat, GrantSigningKeyFile), "session key")

	got, err := Resolve(work, &seat)
	if err != nil || got.Root != seat || got.State != StateGrantSeat {
		t.Fatalf("grant seat: got %+v, %v", got, err)
	}
}

// A grant never carries its resident's key or records: a seat that also
// holds one is mixed, and so is a resident home holding a session key.
func TestResolveRefusesAGrantSeatMixedWithResidentFiles(t *testing.T) {
	isolate(t)
	work := canonicalTempDir(t)
	var refusal *NotStandingError
	for _, name := range []string{"signing.key", "identity.yaml", "workspace.yaml", "teams.yaml", "team-certs", "encryption.yaml"} {
		seat := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "seat"))
		writeFile(t, filepath.Join(seat, GrantFile), "version: 1\n")
		writeFile(t, filepath.Join(seat, GrantSigningKeyFile), "session key")
		writeFile(t, filepath.Join(seat, name), "resident")
		if _, err := Resolve(work, &seat); !errors.As(err, &refusal) || refusal.Reason != ReasonMixed {
			t.Fatalf("a seat holding %s: want mixed refusal, got %v", name, err)
		}
	}
	resident := makeStandingHome(t, filepath.Join(work, "resident"))
	writeSharedLayout(t, resident)
	writeFile(t, filepath.Join(resident, GrantSigningKeyFile), "session key")
	if _, err := Resolve(work, &resident); !errors.As(err, &refusal) || refusal.Reason != ReasonMixed {
		t.Fatalf("a resident home holding a session key: want mixed refusal, got %v", err)
	}
}

// A seat's files carry aw's names, so a seat is aw's grant home in its
// formats.
func TestGrantSeatFilesAreAwsGrantHomeFiles(t *testing.T) {
	root := canonicalTempDir(t)
	if filepath.Base(awconfig.GrantHomeStatePath(root)) != GrantFile || filepath.Base(awconfig.GrantHomeSigningKeyPath(root)) != GrantSigningKeyFile {
		t.Fatalf("seat files %s and %s are not aw's %s and %s", GrantFile, GrantSigningKeyFile,
			awconfig.GrantHomeStatePath(root), awconfig.GrantHomeSigningKeyPath(root))
	}
}
