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
			err = &founderauth.Error{Status: 202, Code: "issuance_pending", Message: "retained request awaits signing"}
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
