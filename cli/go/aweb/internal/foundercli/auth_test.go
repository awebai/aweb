//go:build !windows

package foundercli

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExplicitAuthSelectorsAreNeverDiscarded(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	selection := personlocal.Selection{Version: 1, Kind: "hosted", ID: "did:aw:original", Home: filepath.Join(root, "login"), Origin: "https://cloud.example.test", Registry: "https://registry.example.test", Domain: "example.test", Address: "person@example.test"}
	if err := personlocal.Select(selection); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		flag, value string
		allowed     bool
	}{
		{"registry", "https://other.example.test", false},
		{"auth-home", filepath.Join(root, "other"), false},
		{"service", "https://other.example.test", false},
		{"registry", "https://REGISTRY.example.test:443/", true},
		{"auth-home", selection.Home, true},
		{"service", "https://CLOUD.example.test:443/", true},
	} {
		cmd := &cobra.Command{}
		AddAuthFlags(cmd)
		if err := cmd.Flags().Set(scenario.flag, scenario.value); err != nil {
			t.Fatal(err)
		}
		options, err := authOptions(cmd, "")
		if (err == nil) != scenario.allowed {
			t.Fatalf("%s=%s: %v", scenario.flag, scenario.value, err)
		}
		if err != nil && !strings.Contains(err.Error(), "supply its ADDRESS explicitly") {
			t.Fatal(err)
		}
		if err == nil && (options.Home != selection.Home || options.Registry != selection.Registry) {
			t.Fatal("canonical matching neighbor changed original")
		}
	}
}

func TestOnlyExplicitPendingErrorsAreReportedAsPending(t *testing.T) {
	for _, pending := range []bool{false, true} {
		cmd := &cobra.Command{}
		cmd.PersistentFlags().Bool("json", true, "")
		var output bytes.Buffer
		cmd.SetOut(&output)
		var err error = errors.New("local protected state is unreadable")
		if pending {
			err = &founderauth.Error{Status: 202, Code: "sign_in_pending", Message: "the emailed code is still to be entered"}
		}
		_ = writeAuth(cmd, "alice@example.com", founderauth.IdentityResult{}, err)
		var answer map[string]any
		if err := json.Unmarshal(output.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		if (answer["status"] == "pending") != pending {
			t.Fatalf("misclassified error: %s", output.String())
		}
	}
}

func TestCompletedAnswersKeepSelectionAdvisoryAndSuccessfulStatus(t *testing.T) {
	for _, auth := range []bool{false, true} {
		cmd := &cobra.Command{}
		cmd.PersistentFlags().Bool("json", true, "")
		var output bytes.Buffer
		cmd.SetOut(&output)
		advisory := &personlocal.SelectionAdvisory{Status: "retained_other", ID: "did:aw:retained", Domain: "other.example", Message: "Use aweb auth select to switch explicitly."}
		var err error
		if auth {
			err = writeAuth(cmd, "alice@example.com", founderauth.IdentityResult{Status: "registered", Selection: advisory}, nil)
		} else {
			err = WriteAnswer(cmd, true, orgcreate.Result{Status: "created", Code: "organisation_ready", Message: "Organisation verified. " + advisory.Message, Selection: advisory}, nil)
		}
		if err != nil {
			t.Fatal("successful outcome returned an error:", err)
		}
		var answer struct {
			Status    string                         `json:"status"`
			Message   string                         `json:"message"`
			Selection *personlocal.SelectionAdvisory `json:"selection"`
		}
		decoder := json.NewDecoder(&output)
		if err := decoder.Decode(&answer); err != nil {
			t.Fatal(err)
		}
		want := "created"
		if auth {
			want = "registered"
		}
		if answer.Status != want || answer.Selection == nil || answer.Selection.ID != advisory.ID || !strings.Contains(answer.Message, "aweb auth select") {
			t.Fatalf("completion was misreported: %+v", answer)
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			t.Fatalf("more than one result: %v", err)
		}
	}
}

// auth status names a selected founder by their organization's domain, as
// a person recognises it, not by their did (aweb-adyx.11.18).
func TestAuthStatusNamesTheFounderByTheirOrganization(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.PersistentFlags().Bool("json", false, "")
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := writeAuth(cmd, "", founderauth.IdentityResult{Status: "registered", ID: "did:aw:founder", Domain: "acme.example"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "Signed in as the founder of acme.example.\n" {
		t.Fatalf("auth status says %q", got)
	}
}

// The sign-in flags say what they are in plain words (aweb-adyx.11.18).
func TestAuthFlagsSayWhatTheyAre(t *testing.T) {
	cmd := &cobra.Command{}
	AddAuthFlags(cmd)
	for flag, want := range map[string]string{
		"auth-home": "Where this machine keeps your email sign-in (default: one for each service and email)",
		"registry":  "The registry that holds your ID, when it is not the one the service names",
	} {
		if got := cmd.Flag(flag).Usage; got != want {
			t.Errorf("--%s says %q, want %q", flag, got, want)
		}
	}
}

// The command a retained-selection advisory prints is one auth select
// parses as the sign-in it names: its selectors as flags and its email as
// the one argument, an email that starts with a hyphen included
// (aweb-adyx.11.18, review 6300bd82).
func TestTheAdvisoryCommandParsesAsAuthSelect(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	founder := personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:first", Home: filepath.Join(root, "founder"), Domain: "acme.example", Registry: "https://registry.example.test"}
	if err := personlocal.Choose(founder); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"pat@acme.example", "-pat@acme.example"} {
		hosted := personlocal.Selection{Version: 1, Kind: "hosted", ID: "did:aw:pat", Domain: "acme.example", Address: address,
			Origin: "https://other.example.test", Home: filepath.Join(root, "my sign-in"), Registry: "https://reg.other.example.test"}
		advisory, err := personlocal.SelectForCompletion(hosted)
		if err != nil || advisory == nil {
			t.Fatalf("%s: %+v, %v", address, advisory, err)
		}
		_, printed, ok := strings.Cut(advisory.Message, "run:\n\n  ")
		if !ok {
			t.Fatalf("%s: no command in %q", address, advisory.Message)
		}
		out, err := exec.Command("/bin/sh", "-c", "set -- "+printed+"; for a; do printf '%s\\n' \"$a\"; done").Output()
		if err != nil {
			t.Fatalf("%s: %s: %v", address, printed, err)
		}
		argv := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(argv) < 3 || strings.Join(argv[:3], " ") != "aweb auth select" {
			t.Fatalf("%s: %q", address, argv)
		}
		auth := NewAuthCommand(nil)
		choose, _, err := auth.Find([]string{"select"})
		if err != nil {
			t.Fatal(err)
		}
		if err := choose.ParseFlags(argv[3:]); err != nil {
			t.Fatalf("%s: auth select refuses %s: %v", address, printed, err)
		}
		get := func(flag string) string { v, _ := choose.Flags().GetString(flag); return v }
		if args := choose.Flags().Args(); len(args) != 1 || args[0] != address ||
			get("service") != hosted.Origin || get("auth-home") != hosted.Home || get("registry") != hosted.Registry {
			t.Fatalf("%s: auth select parses %s as %q, service %q, home %q, registry %q", address, printed, args, get("service"), get("auth-home"), get("registry"))
		}
	}
}

// auth select with an address nobody signed in with on this machine says so
// and names the command that lists who did, in place of the error of the file
// it looked for (aweb-aehv (c); the 0.1.5 walk printed "lstat .../founder-auth/
// <hash>: no such file or directory").
func TestAuthSelectOfAnAddressNobodySavedSaysSo(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", "")
	auth := NewAuthCommand(nil)
	auth.SetArgs([]string{"select", "pat@acme.example"})
	auth.SetOut(io.Discard)
	auth.SetErr(io.Discard)
	err = auth.Execute()
	want := "Nobody has signed in on this machine as pat@acme.example. To see who has, run:\n\n  aweb auth list"
	if err == nil || err.Error() != want {
		t.Fatalf("auth select of an unsaved address: %v, want %q", err, want)
	}
}
