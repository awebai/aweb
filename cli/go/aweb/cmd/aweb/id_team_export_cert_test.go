package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// treeOf is every entry under root with its mode and contents.
func treeOf(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		value := info.Mode().String()
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			value += " " + string(raw)
		}
		tree[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func requireNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s exists: %v", path, err)
	}
}

func exportWrite(path string, data []byte) error {
	return atomicfile.WriteExclusive(path, data, 0o644)
}

// export runs the person's export of the world's membership to a new path,
// with the person's terminal and keychain, as person sees fit.
func (w seatBindingMembershipWorld) export(t *testing.T, ctx context.Context, person *personSelection, resolver awid.TXTResolver) (string, teamExportCertOutput, error) {
	t.Helper()
	path := filepath.Join(canonicalDir(t), "membership.json")
	out, err := executeTeamExportCert(ctx, person, w.op.domain, "crew", w.handback.CertificateID, "", path, resolver, exportWrite)
	return path, out, err
}

func TestTeamExportCert(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	person := func() *personSelection { return w.person.personAtTerminal(true, nil).Person }

	t.Run("the person exports their current membership, which the preflight accepts", func(t *testing.T) {
		t.Setenv(standinghome.EnvVar, w.machine.Root)
		decoy := treeOf(t, w.machine.Root)
		selected := person()
		show := &bytes.Buffer{}
		selected.Show = show
		path, out, err := w.export(t, ctx, selected, resolver)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, encodeMembershipHandback(w.handback)) {
			t.Fatalf("exported %q, want the person's member read %q", raw, encodeMembershipHandback(w.handback))
		}
		want := teamExportCertOutput{Status: "exported", TeamID: w.op.teamID, Alias: "person", CertificateID: w.handback.CertificateID, CertificateSHA256: w.handback.CertificateSHA256, ExportPath: path}
		if out != want {
			t.Fatalf("output %+v, want %+v", out, want)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("the export's mode: %v (%v)", info.Mode(), err)
		}
		if !strings.Contains(show.String(), "Sign as "+w.person.Person.StableID) || !strings.Contains(show.String(), w.handback.CertificateID) {
			t.Fatalf("the person was not told what they sign: %q", show.String())
		}
		if !reflect.DeepEqual(treeOf(t, w.machine.Root), decoy) {
			t.Fatal("the export changed the ambient standing home")
		}
		if _, _, err := membershipFactsNow(ctx, handbackRef(t, raw), w.binding, resolver); err != nil {
			t.Fatalf("the preflight refused the export: %v", err)
		}
	})

	t.Run("an ordinary relative path is written at the absolute path it was checked as", func(t *testing.T) {
		dir := canonicalDir(t)
		t.Chdir(dir)
		out, err := executeTeamExportCert(ctx, person(), w.op.domain, "crew", w.handback.CertificateID, "", "./exports/./membership.json", resolver, exportWrite)
		if err == nil || !strings.Contains(err.Error(), "no such file") {
			t.Fatalf("a missing directory: %+v, %v", out, err)
		}
		if err := os.Mkdir(filepath.Join(dir, "exports"), 0o700); err != nil {
			t.Fatal(err)
		}
		out, err = executeTeamExportCert(ctx, person(), w.op.domain, "crew", w.handback.CertificateID, "", "./exports/./membership.json", resolver, exportWrite)
		want := filepath.Join(dir, "exports", "membership.json")
		if err != nil || out.ExportPath != want {
			t.Fatalf("exported %+v (%v), want export_path %s", out, err, want)
		}
		if raw, err := os.ReadFile(want); err != nil || !bytes.Equal(raw, encodeMembershipHandback(w.handback)) {
			t.Fatalf("the file at %s: %q, %v", want, raw, err)
		}
	})

	t.Run("a person with no record on this machine", func(t *testing.T) {
		selected := person()
		_, other := seatBindingTestDIDKey(t)
		selected.ID = other
		path, _, err := w.export(t, ctx, selected, resolver)
		if err == nil {
			t.Fatal("exported for a person with no record")
		}
		requireNoFile(t, path)
	})

	t.Run("a person who is not the certificate's member", func(t *testing.T) {
		other := registeredPerson(t, ctx, w.op.stack, w.op.stack.RegistryURL, w.op.domain, w.op.controller)
		path, _, err := w.export(t, ctx, other.personAtTerminal(true, nil).Person, resolver)
		if err == nil {
			t.Fatal("another person exported the membership")
		}
		requireNoFile(t, path)
	})

	t.Run("a person who is not at a terminal", func(t *testing.T) {
		selected := person()
		prompted := false
		selected.Terminal = func() error { return errors.New("no terminal") }
		selected.Prompt = func(string) ([]byte, error) { prompted = true; return []byte(personPassphrase), nil }
		path, _, err := w.export(t, ctx, selected, resolver)
		if err == nil || prompted {
			t.Fatalf("exported (%v) or prompted (%v) with no terminal", err, prompted)
		}
		requireNoFile(t, path)
	})

	t.Run("a signer the person cancels", func(t *testing.T) {
		selected := person()
		selected.Prompt = func(string) ([]byte, error) { return nil, errors.New("cancelled") }
		path, _, err := w.export(t, ctx, selected, resolver)
		if err == nil {
			t.Fatal("exported with a cancelled signer")
		}
		requireNoFile(t, path)
	})

	t.Run("a person whose selection changes during the prompt", func(t *testing.T) {
		selected := person()
		selected.Prompt = func(string) ([]byte, error) {
			record, err := awconfig.LoadHumanRecord(w.op.domain, w.person.Person.StableID)
			if err != nil {
				return nil, err
			}
			record.RegistryOperatorOrigin = "https://operator.elsewhere.example"
			if err := awconfig.SaveHumanRecord(record); err != nil {
				return nil, err
			}
			return []byte(personPassphrase), nil
		}
		defer func() {
			if err := awconfig.SaveHumanRecord(w.person.Person); err != nil {
				t.Fatal(err)
			}
		}()
		path, _, err := w.export(t, ctx, selected, resolver)
		if err == nil {
			t.Fatal("exported after the selection changed")
		}
		requireNoFile(t, path)
	})

	t.Run("a team namespace whose _awid record names another registry", func(t *testing.T) {
		elsewhere := namespaceTXT{
			TXTResolver: resolver, name: awid.AWIDTXTName(w.op.domain),
			value: "awid=v1; controller=" + didOf(w.op.controller) + "; registry=https://registry.elsewhere.example;",
		}
		prompted := false
		selected := person()
		selected.Prompt = func(string) ([]byte, error) { prompted = true; return []byte(personPassphrase), nil }
		path, _, err := w.export(t, ctx, selected, elsewhere)
		if err == nil || prompted {
			t.Fatalf("exported (%v) or prompted (%v) against another registry", err, prompted)
		}
		requireNoFile(t, path)
	})
}

// The person's own record must hold a global membership naming them: a
// local certificate, or one naming another ID at their key, is not theirs to
// export.
func TestTeamExportCertRefusesACertificateThatIsNotThePersonsGlobalMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	// A member has one standing certificate: theirs ends before another is made.
	end := func(t *testing.T, certificateID string) {
		t.Helper()
		if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
			Team: "crew", Namespace: w.op.domain, Registry: w.op.pin(t), CertificateID: certificateID,
		}, resolver); err != nil {
			t.Fatal(err)
		}
	}
	end(t, w.handback.CertificateID)
	for name, request := range map[string]teamAddMemberRequest{
		"a local membership":          {DID: w.person.Person.DIDKey, DIDAW: w.person.Person.StableID, Name: "local", Local: true},
		"a membership of another DID": {DID: w.person.Person.DIDKey, DIDAW: w.binding.Issuer.ID, Name: "other", Global: true},
	} {
		t.Run(name, func(t *testing.T) {
			request.Team, request.Namespace, request.Registry = "crew", w.op.domain, w.op.pin(t)
			added, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), request, resolver)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(canonicalDir(t), "membership.json")
			_, err = executeTeamExportCert(ctx, w.person.personAtTerminal(true, nil).Person, w.op.domain, "crew", added.CertificateID, "", path, resolver, exportWrite)
			if err == nil {
				t.Fatal("exported a certificate that is not the person's global membership")
			}
			requireNoFile(t, path)
			end(t, added.CertificateID)
		})
	}
}

// The export's file is created exclusively. A destination already there is
// refused and left as it was; a write refused before its link leaves
// nothing; a write whose link succeeded but whose completion is unconfirmed
// reports the error with no success, and keeps the complete file.
func TestTeamExportCertWriteFaults(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	export := func(path string, write func(string, []byte) error) (teamExportCertOutput, error) {
		return executeTeamExportCert(ctx, w.person.personAtTerminal(true, nil).Person, w.op.domain, "crew", w.handback.CertificateID, "", path, resolver, write)
	}

	t.Run("an existing destination", func(t *testing.T) {
		path := filepath.Join(canonicalDir(t), "membership.json")
		if err := os.WriteFile(path, []byte("occupant"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := export(path, exportWrite)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "export_exists" || refused.exit != 2 || out != (teamExportCertOutput{}) {
			t.Fatalf("got %+v, %v; want an export_exists refusal", out, err)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != "occupant" {
			t.Fatalf("the occupant was changed: %q (%v)", raw, err)
		}
	})

	t.Run("a write refused before its link", func(t *testing.T) {
		path := filepath.Join(canonicalDir(t), "absent", "membership.json")
		out, err := export(path, exportWrite)
		if err == nil || out != (teamExportCertOutput{}) {
			t.Fatalf("got %+v, %v; want a refused write", out, err)
		}
		requireNoFile(t, path)
	})

	t.Run("a parent replaced by a link while the person signs", func(t *testing.T) {
		parent := filepath.Join(canonicalDir(t), "exports")
		if err := os.Mkdir(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := canonicalDir(t)
		path := filepath.Join(parent, "membership.json")
		selected := w.person.personAtTerminal(true, nil).Person
		selected.Prompt = func(string) ([]byte, error) {
			if err := os.Rename(parent, parent+".moved"); err != nil {
				return nil, err
			}
			if err := os.Symlink(outside, parent); err != nil {
				return nil, err
			}
			return []byte(personPassphrase), nil
		}
		out, err := executeTeamExportCert(ctx, selected, w.op.domain, "crew", w.handback.CertificateID, "", path, resolver, exportWrite)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "export_path" || out != (teamExportCertOutput{}) {
			t.Fatalf("got %+v, %v; want an export_path refusal", out, err)
		}
		requireNoFile(t, filepath.Join(outside, "membership.json"))
		requireNoFile(t, filepath.Join(parent+".moved", "membership.json"))
	})

	t.Run("a linked write whose directory sync fails", func(t *testing.T) {
		dir := canonicalDir(t)
		path := filepath.Join(dir, "membership.json")
		defer func() { _ = os.Chmod(dir, 0o700) }()
		// Without read permission the directory still takes the link and
		// the temp file's removal, and cannot be opened to sync.
		unconfirmed := func(path string, data []byte) error {
			return atomicfile.Options{Mode: 0o644, Exclusive: true, BeforeCommit: func() {
				if err := os.Chmod(dir, 0o300); err != nil {
					t.Error(err)
				}
			}}.Write(path, data)
		}
		out, err := export(path, unconfirmed)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "export_unconfirmed" || refused.exit != 1 || out != (teamExportCertOutput{}) {
			t.Fatalf("got %+v, %v; want an export_unconfirmed refusal with exit 1", out, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, encodeMembershipHandback(w.handback)) {
			t.Fatalf("the complete export was not kept: %q (%v)", raw, err)
		}
	})
}

// Every selector combination outside the export's one form is refused as
// usage, naming --export, before any read, and no file appears. The ambient
// standing home is never the signer, and is left as it was, also when the
// export itself is refused: here, at no terminal, before the person's record
// is read.
func TestTeamFetchCertExportSelectorGuards(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	decoy := filepath.Join(canonicalDir(t), "decoy")
	if err := standinghome.WriteMarker(decoy); err != nil {
		t.Fatal(err)
	}
	t.Setenv(standinghome.EnvVar, decoy)
	before := treeOf(t, decoy)
	_, person := seatBindingTestDIDKey(t)
	path := filepath.Join(canonicalDir(t), "membership.json")
	operands := []string{"id", "team", "fetch-cert", "--team", "crew", "--namespace", "new.example", "--cert-id", "c1"}
	for name, c := range map[string]struct {
		extra  []string
		refuse string
	}{
		"a person installing beside a home":  {[]string{"--human", person, "--human-domain", "person.example"}, personHomeConflict},
		"empty person selectors":             {[]string{"--human", "", "--human-domain", ""}, "--human and --human-domain are both required"},
		"an empty --human":                   {[]string{"--human", ""}, "--human and --human-domain are both required"},
		"an empty --human-domain":            {[]string{"--human-domain", ""}, "--human and --human-domain are both required"},
		"--export with no person selected":   {[]string{"--export", path}, "You are not signed in"},
		"--export with --human alone":        {[]string{"--export", path, "--human", person}, "needs both --human and --human-domain"},
		"--export with --human-domain alone": {[]string{"--export", path, "--human-domain", "person.example"}, "needs both --human and --human-domain"},
		"--export with --identity-home":      {[]string{"--export", path, "--human", person, "--human-domain", "person.example", "--identity-home", decoy}, "takes no --identity-home"},
		"--export with --force":              {[]string{"--export", path, "--human", person, "--human-domain", "person.example", "--force"}, "--force does not apply to --export"},
		"--export to stdout":                 {[]string{"--export", "-", "--human", person, "--human-domain", "person.example"}, "never written to stdout"},
		"--export to an empty path":          {[]string{"--export", "", "--human", person, "--human-domain", "person.example"}, "never written to stdout"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := runCLI(append(append(append([]string{}, operands...), c.extra...), "--json"), &stdout, &stderr)
			if exit != 2 || !strings.Contains(stdout.String(), `"code":"error"`) || !strings.Contains(stdout.String(), c.refuse) {
				t.Fatalf("exit %d, stdout %s, stderr %s; want a usage refusal saying %q", exit, stdout.String(), stderr.String(), c.refuse)
			}
			requireNoFile(t, path)
		})
	}

	t.Run("the export's one form, beside an ambient home", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(operands, "--export", path, "--human", person, "--human-domain", "person.example", "--json"), &stdout, &stderr)
		if exit == 0 || !strings.Contains(stdout.String(), `"error"`) {
			t.Fatalf("exit %d, stdout %s, stderr %s", exit, stdout.String(), stderr.String())
		}
		requireNoFile(t, path)
	})
	if !reflect.DeepEqual(treeOf(t, decoy), before) {
		t.Fatal("the export guards changed the ambient standing home")
	}
}

// The export's file is checked by the strict checked-output policy
// (pathpreflight with no exception): under a parent that is a link, even one
// above the temporary directory, it is refused before anything is read, where the exclusive writer would follow the link (Install's
// G5 e59dc2d5 review witnesses, kept as controls). An ordinary parent passes.
func TestTeamExportCertRefusesALinkedOutputPath(t *testing.T) {
	_, person := seatBindingTestDIDKey(t)
	outside := canonicalDir(t)
	link := filepath.Join(canonicalDir(t), "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(link, "membership.json")
	selection := func(path string) error {
		cmd := newTeamFetchCertCmd()
		if err := cmd.ParseFlags([]string{"--export", path, "--human", person, "--human-domain", "person.example"}); err != nil {
			t.Fatal(err)
		}
		_, err := teamExportSelection(cmd, person, "person.example", path, false)
		return err
	}

	var refused *refusal
	if err := selection(linked); !errors.As(err, &refused) || refused.code != "export_path" || refused.exit != 2 {
		t.Fatalf("a linked parent: %v; want an export_path refusal", err)
	}
	if err := selection(filepath.Join(canonicalDir(t), "membership.json")); err != nil {
		t.Fatalf("an ordinary parent: %v", err)
	}
	if err := selection(filepath.Join(canonicalDir(t), "absent", "membership.json")); err != nil {
		t.Fatalf("an ordinary parent not yet made: %v", err)
	}
	// A spelling with a .. segment is refused: the check would read its
	// cleaned form while the writer resolved the link (Install's 6d883f91
	// review witness, kept as a control).
	other := canonicalDir(t)
	if err := os.Mkdir(filepath.Join(other, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	root := canonicalDir(t)
	if err := os.Symlink(filepath.Join(other, "child"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	dotted := filepath.Join(root, "link") + string(filepath.Separator) + ".." + string(filepath.Separator) + "membership.json"
	t.Chdir(root)
	if err := selection("./link/./membership.json"); !errors.As(err, &refused) || refused.code != "export_path" {
		t.Fatalf("a relative path through the link: %v; want an export_path refusal", err)
	}
	if err := selection("./membership.json"); err != nil {
		t.Fatalf("an ordinary relative path: %v", err)
	}
	if err := selection(dotted); !errors.As(err, &refused) || refused.code != "export_path" {
		t.Fatalf("a path with dot segments: %v; want an export_path refusal", err)
	}
	var dottedOut, dottedErr bytes.Buffer
	dottedExit := runCLI([]string{"id", "team", "fetch-cert", "--team", "crew", "--namespace", "new.example", "--cert-id", "c1",
		"--export", dotted, "--human", person, "--human-domain", "person.example", "--json"}, &dottedOut, &dottedErr)
	if dottedExit != 2 || !strings.Contains(dottedOut.String(), `"code":"export_path"`) {
		t.Fatalf("exit %d, stdout %s; want an export_path refusal", dottedExit, dottedOut.String())
	}
	requireNoFile(t, filepath.Join(other, "membership.json"))
	requireNoFile(t, filepath.Join(root, "membership.json"))

	// No link is excepted, also one the temporary directory lies beneath.
	tmp := filepath.Join(link, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	if err := selection(filepath.Join(tmp, "membership.json")); !errors.As(err, &refused) || refused.code != "export_path" {
		t.Fatalf("a link above the temporary directory: %v; want an export_path refusal", err)
	}

	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"id", "team", "fetch-cert", "--team", "crew", "--namespace", "new.example", "--cert-id", "c1",
		"--export", linked, "--human", person, "--human-domain", "person.example", "--json"}, &stdout, &stderr)
	if exit != 2 || !strings.Contains(stdout.String(), `"code":"export_path"`) {
		t.Fatalf("exit %d, stdout %s, stderr %s; want an export_path refusal", exit, stdout.String(), stderr.String())
	}
	requireNoFile(t, filepath.Join(outside, "membership.json"))
}

// exportArtifactAt is a handback whose artifact is exactly size bytes, with
// its certificate field within its bound and readable by the preflight:
// each U+2028 is three bytes in the field and six, escaped, in the artifact.
func exportArtifactAt(t *testing.T, size int) awid.MembershipHandback {
	t.Helper()
	h := awid.MembershipHandback{RegistryURL: "https://registry.example", TeamID: "crew:team.example", CertificateID: "c1", CertificateSHA256: strings.Repeat("a", 64)}
	rest := size - len(encodeMembershipHandback(h))
	escaped := rest/6 - 10
	h.Certificate = strings.Repeat("a", rest-6*escaped) + strings.Repeat(" ", escaped)
	if raw := encodeMembershipHandback(h); len(raw) != size || len(h.Certificate) > awid.MaxTeamCertificateHeaderBytes {
		t.Fatalf("built %d bytes with a %d-byte field", len(raw), len(h.Certificate))
	}
	return h
}

// The artifact the export writes is one its own preflight reads: the
// certificate field at most 8192 bytes, the whole at most 16384 with its LF,
// each bound exact, and then read back by the preflight's reader.
func TestTeamExportArtifactBounds(t *testing.T) {
	h := awid.MembershipHandback{RegistryURL: "https://registry.example", TeamID: "crew:team.example", CertificateID: "c1", CertificateSHA256: strings.Repeat("a", 64)}
	with := func(certificate string) awid.MembershipHandback { h := h; h.Certificate = certificate; return h }
	for name, c := range map[string]struct {
		h    awid.MembershipHandback
		code string
	}{
		"a field of 8192 bytes":                  {with(strings.Repeat("a", 8192)), ""},
		"a field of 8193 bytes":                  {with(strings.Repeat("a", 8193)), "export_too_large"},
		"an artifact of 16384 bytes":             {exportArtifactAt(t, 16384), ""},
		"an artifact of 16385 bytes":             {exportArtifactAt(t, 16385), "export_too_large"},
		"a field the preflight's reader refuses": {with("a\vb"), "export_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := exportArtifact(c.h)
			if c.code == "" {
				if err != nil || !bytes.Equal(raw, encodeMembershipHandback(c.h)) {
					t.Fatalf("refused (%v) within the bounds", err)
				}
				if _, err := parseMembershipHandback(raw); err != nil {
					t.Fatalf("the preflight's reader refuses what the export accepts: %v", err)
				}
				return
			}
			var refused *refusal
			if raw != nil || !errors.As(err, &refused) || refused.code != c.code || refused.exit != 2 {
				t.Fatalf("got %d bytes, %v; want a %s refusal", len(raw), err, c.code)
			}
		})
	}
}

// A registry answer whose certificate field is padded with whitespace still
// verifies, since the certificate is decoded trimmed, but the field is kept
// as returned. A field past its bound, an artifact past its bound with the
// field within, and a field the preflight's reader refuses within both are
// refused with no file; a field at its bound is written
// (Protocol's G5 e59dc2d5 review detector, kept as a control: a proxy that
// forwards every real request and answer and pads the one certificate field).
func TestTeamExportCertRefusesAnOversizedMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	target, err := url.Parse(w.op.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	field := len(w.handback.Certificate)
	for name, c := range map[string]struct {
		pad    string
		code   string
		reason string
	}{
		"a field at its bound":                          {strings.Repeat(" ", awid.MaxTeamCertificateHeaderBytes-field), "", ""},
		"a field one byte past its bound":               {strings.Repeat(" ", awid.MaxTeamCertificateHeaderBytes-field+1), "export_too_large", "certificate field"},
		"a field far past its bound":                    {strings.Repeat(" ", 17000), "export_too_large", "certificate field"},
		"an artifact past its bound, field within":      {strings.Repeat("\v", awid.MaxTeamCertificateHeaderBytes-field), "export_too_large", "membership artifact"},
		"a field within both bounds the reader refuses": {strings.Repeat("\v", 10), "export_invalid", "control character"},
	} {
		t.Run(name, func(t *testing.T) {
			rewritten := 0
			proxy := httputil.NewSingleHostReverseProxy(target)
			proxy.Transport = awid.NewAPITransport()
			if client := w.op.stack.RegistryHTTPClient(t); client != nil {
				proxy.Transport = client.Transport
			}
			proxy.ModifyResponse = func(res *http.Response) error {
				if res.Request.Method != http.MethodGet || !strings.Contains(res.Request.URL.Path, "/certificates/") || strings.HasSuffix(res.Request.URL.Path, "/status") || res.StatusCode != http.StatusOK {
					return nil
				}
				raw, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil {
					return err
				}
				var object map[string]any
				if err := json.Unmarshal(raw, &object); err != nil {
					return err
				}
				certificate, ok := object["certificate"].(string)
				if !ok {
					return fmt.Errorf("no certificate field in %s", raw)
				}
				object["certificate"] = c.pad + certificate
				rewritten++
				if raw, err = json.Marshal(object); err != nil {
					return err
				}
				res.Body = io.NopCloser(bytes.NewReader(raw))
				res.ContentLength = int64(len(raw))
				res.Header.Del("Content-Length")
				return nil
			}
			peer := httptest.NewServer(proxy)
			defer peer.Close()
			// The team namespace's _awid record names no registry, so the
			// person's recorded pin, here the proxy, stands.
			record := *w.person.Person
			record.RegistryURL, record.RegistryOperatorOrigin = peer.URL, peer.URL
			if err := awconfig.SaveHumanRecord(&record); err != nil {
				t.Fatal(err)
			}
			path, out, err := w.export(t, ctx, w.person.personAtTerminal(true, nil).Person, w.op.stack.TXTResolver())
			if rewritten != 1 {
				t.Fatalf("the certificate answer was rewritten %d times (%v)", rewritten, err)
			}
			if c.code == "" {
				raw, readErr := os.ReadFile(path)
				if err != nil || readErr != nil || out.ExportPath != path {
					t.Fatalf("a field at its bound: %v (%v)", err, readErr)
				}
				parsed, err := parseMembershipHandback(raw)
				if err != nil || len(parsed.Certificate) != awid.MaxTeamCertificateHeaderBytes {
					t.Fatalf("the written field: %d bytes, %v", len(parsed.Certificate), err)
				}
				return
			}
			var refused *refusal
			if !errors.As(err, &refused) || refused.code != c.code || !strings.Contains(refused.message, c.reason) || out != (teamExportCertOutput{}) {
				t.Fatalf("got %+v, %v; want a %s refusal naming the %s", out, err, c.code, c.reason)
			}
			requireNoFile(t, path)
		})
	}
}

// A machine recorded as a person exports nothing. A person whose ID
// certificate is revoked can still export, since their team certificate
// stands, but the export starts no seat: whoever uses it checks the person.
func TestTeamExportCertOfAPersonWhoIsNotACurrentHuman(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()

	t.Run("a machine recorded as a person", func(t *testing.T) {
		chain, err := standinghome.LoadInstalledChain(w.machine.Root)
		if err != nil || chain == nil {
			t.Fatalf("the machine's chain: %v", err)
		}
		machine := *w.person.Person
		machine.StableID, machine.DIDKey = w.binding.Issuer.ID, w.binding.Issuer.DIDKey
		if err := awconfig.SaveHumanRecord(&machine); err != nil {
			t.Fatal(err)
		}
		dir, err := awconfig.HumanRecordDir(machine.Domain, machine.StableID)
		if err != nil {
			t.Fatal(err)
		}
		if err := awconfig.SaveInstalledIDChain(dir, chain); err != nil {
			t.Fatal(err)
		}
		// The keychain holds the machine's key under its ID, so only the
		// kind check stands between this record and the signature.
		key, err := awid.LoadSigningKey(filepath.Join(w.machine.Root, "signing.key"))
		if err != nil {
			t.Fatal(err)
		}
		if err := awid.InstallHumanKey(w.person.Keychain, machine.StableID, key, []byte(personPassphrase)); err != nil {
			t.Fatal(err)
		}
		selected := w.person.personAtTerminal(true, nil).Person
		selected.ID = machine.StableID
		prompted := false
		selected.Prompt = func(string) ([]byte, error) { prompted = true; return []byte(personPassphrase), nil }
		path, _, err := w.export(t, ctx, selected, resolver)
		if err == nil || prompted {
			t.Fatalf("exported (%v) or prompted (%v) as a machine", err, prompted)
		}
		requireNoFile(t, path)
	})

	t.Run("a person whose ID certificate is revoked exports, and no seat is started with it", func(t *testing.T) {
		dir, err := awconfig.HumanRecordDir(w.op.domain, w.person.Person.StableID)
		if err != nil {
			t.Fatal(err)
		}
		installed, err := awconfig.LoadInstalledIDChain(dir)
		if err != nil || installed == nil {
			t.Fatalf("the person's chain: %v", err)
		}
		head := leafIDOfChain(t, installed.Bundle)
		if _, err := w.op.registry(t).RevokeIDCertificateAt(ctx, w.op.stack.RegistryURL, w.op.domain, w.person.Person.StableID, awid.KeySigner(w.op.controller), &head, nil); err != nil {
			t.Fatalf("revoke the person: %v", err)
		}
		path, _, err := w.export(t, ctx, w.person.personAtTerminal(true, nil).Person, resolver)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		run := w.preflight(t, writeSeatBindingJSON(t, map[string]any{
			"surface": seatBindingTestSurface(), "mode": "check", "stage": "before_create", "binding": w.bindingJSON(t),
			"membership": map[string]any{"path": path, "sha256": fileSHA256(t, path)},
		}))
		if refused := run.refusal(t); refused["code"] != codeSeatBindingMismatch || run.exit != 2 {
			t.Fatalf("before_create with a revoked person's export: exit %d, %v", run.exit, refused)
		}
	})
}

// The member read goes only to the person's own checked pin, and never to a
// registry other than the one the team namespace's _awid record names: a
// person registered at another registry is refused before any prompt or team
// read, though their own identity verifies there.
func TestTeamExportCertRefusesAPersonWhosePinIsNotTheTeamNamespaces(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newCrossIssuerWorld(t, ctx)
	person := registeredPerson(t, ctx, world.stack, world.idRegistry, world.idDomain, world.idNamespaceKey)
	prompted := false
	selected := person.personAtTerminal(true, nil).Person
	selected.Prompt = func(string) ([]byte, error) { prompted = true; return []byte(personPassphrase), nil }
	teamPin, err := awid.CanonicalRegistryServerOrigin(world.teamRegistry)
	if err != nil {
		t.Fatal(err)
	}
	named := namespaceTXT{
		TXTResolver: world.stack.TXTResolver(), name: awid.AWIDTXTName(world.teamDomain),
		value: "awid=v1; controller=" + didOf(world.teamNamespaceKey) + "; registry=" + teamPin + ";",
	}
	path := filepath.Join(canonicalDir(t), "membership.json")
	_, err = executeTeamExportCert(ctx, selected, world.teamDomain, "crew", "c1", "", path, named, exportWrite)
	if err == nil || prompted || !strings.Contains(err.Error(), "registry") {
		t.Fatalf("exported (%v) or prompted (%v) at a registry the team namespace does not name", err, prompted)
	}
	requireNoFile(t, path)
}
