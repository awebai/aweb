package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// aweb status outside an organization's directory is answered here, not by
// the framework, which knows no organization there (aweb-adyx.11.20, W12b):
// who is signed in, their organizations, whether this machine is added and
// by whom, whether the wake service runs, and the one command to run next.
// Inside an organization's directory the framework's status answers, as
// before.
func TestStatusOutsideAnOrganizationSaysWhereYouAreAndWhatIsNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection, _ := selectedFounder(t, w)
	t.Chdir(canonicalDir(t))
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		exit := runCLI(args, &stdout, &stderr)
		return exit, stdout.String(), stderr.String()
	}
	status := func(want string) {
		t.Helper()
		exit, out, errOut := run("status")
		if exit != 0 || errOut != "" || out != want {
			t.Fatalf("aweb status: exit %d\n%s%s\nwant\n%s", exit, out, errOut, want)
		}
	}
	founder := "the founder of " + w.domain

	status("Signed in as " + founder + ".\n" +
		"Organizations: " + w.domain + ".\n" +
		"This machine is not added yet.\n" +
		"The wake service is not installed.\n" +
		"To let your agents run on this computer, run this in your organization's directory:\n\n  aweb machine add\n")

	p := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	p.Terminal = func() error { return nil }
	p.Confirm = func(string) (bool, error) { return true, nil }
	added, err := executeMachineAdd(ctx, p, selection.Registry, resolver)
	if err != nil || added.Status != "added" {
		t.Fatalf("add: %+v, %v", added, err)
	}
	status("Signed in as " + founder + ".\n" +
		"Organizations: " + w.domain + ".\n" +
		"This machine is added, for " + founder + ".\n" +
		"The wake service is not installed, so mail does not reach your agents.\n" +
		"To start it, run:\n\n  aweb wake service install\n")

	exit, out, _ := run("status", "--json")
	var answer struct {
		Person *struct {
			Name      string `json:"name"`
			ID        string `json:"did_aw"`
			SignedOut bool   `json:"signed_out"`
		} `json:"person"`
		Organizations []string `json:"organizations"`
		Machine       struct {
			State   string `json:"state"`
			ID      string `json:"did_aw"`
			AddedBy string `json:"added_by"`
		} `json:"machine"`
		WakeService struct {
			State string `json:"state"`
		} `json:"wake_service"`
		Next string `json:"next"`
	}
	if exit != 0 || json.Unmarshal([]byte(out), &answer) != nil || answer.Person == nil || answer.Person.ID != selection.ID || answer.Person.SignedOut ||
		len(answer.Organizations) != 1 || answer.Organizations[0] != w.domain || answer.Machine.State != "added" ||
		answer.Machine.ID != added.ID || answer.Machine.AddedBy != selection.ID || answer.WakeService.State != "not_installed" ||
		answer.Next != "aweb wake service install" {
		t.Fatalf("aweb status --json: exit %d, %s", exit, out)
	}

	// Another person signed in here sees whose machine it is.
	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	status("Signed in as alice@example.test.\n" +
		"Organizations: none yet.\n" +
		"This machine was added by another person, who is not signed in on this computer.\n" +
		"The wake service is not installed.\n" +
		"To make your organization, run:\n\n  aweb org create NAME\n")

	// Signed out, alice is still the person in use here: she signs in again
	// before anything else, since making an organization needs her session.
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	if exit, out, errOut := run(append([]string{"auth", "logout"}, strings.Fields(alice.SelectCommand())[3:]...)...); exit != 0 {
		t.Fatalf("auth logout: exit %d\n%s%s", exit, out, errOut)
	}
	status("alice@example.test is in use on this computer, and is signed out.\n" +
		"Organizations: none yet.\n" +
		"This machine was added by another person, who is not signed in on this computer.\n" +
		"The wake service is not installed.\n" +
		"To sign in again as alice@example.test, run:\n\n  aweb auth login " + strings.Join(strings.Fields(alice.SelectCommand())[3:], " ") + "\n")
	exit, out, _ = run("status", "--json")
	var signedOut struct {
		Person *struct {
			ID        string `json:"did_aw"`
			SignedOut bool   `json:"signed_out"`
		} `json:"person"`
		Organizations []string `json:"organizations"`
	}
	if exit != 0 || json.Unmarshal([]byte(out), &signedOut) != nil || signedOut.Person == nil || signedOut.Person.ID != alice.ID ||
		!signedOut.Person.SignedOut || signedOut.Organizations == nil {
		t.Fatalf("aweb status --json signed out: exit %d, %s", exit, out)
	}

	// Nobody signed in, on a computer never set up.
	t.Setenv("HOME", canonicalDir(t))
	status("Nobody is signed in on this computer.\n" +
		"Organizations: none yet.\n" +
		"This machine is not added yet.\n" +
		"The wake service is not installed.\n" +
		"To sign in with your email (EMAIL), run:\n\n  aweb auth login EMAIL\n")

	// A link named aweb-org.yaml that leads nowhere makes no organization's
	// directory, as the framework's existsSync reads it.
	dangling := canonicalDir(t)
	if err := os.Symlink(filepath.Join(dangling, "gone"), filepath.Join(dangling, "aweb-org.yaml")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dangling)
	if exit, out, errOut := run("status"); exit != 0 || !strings.HasPrefix(out, "Nobody is signed in on this computer.\n") {
		t.Fatalf("aweb status beside a dangling aweb-org.yaml: exit %d\n%s%s", exit, out, errOut)
	}

	// In an organization's directory, the framework's own status answers.
	org := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(org, "aweb-org.yaml"), []byte("organization: "+w.domain+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(org, "agents")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(inside)
	previousFramework := foregroundFramework
	foregroundFramework = func() (frameworkbundle.Framework, error) {
		return frameworkbundle.Framework{}, errors.New("the framework was asked")
	}
	t.Cleanup(func() { foregroundFramework = previousFramework })
	if exit, out, errOut := run("status"); exit == 0 || !strings.Contains(out+errOut, "the framework was asked") {
		t.Fatalf("aweb status in an organization's directory: exit %d\n%s%s", exit, out, errOut)
	}
}
