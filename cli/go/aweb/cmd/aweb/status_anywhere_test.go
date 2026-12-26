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
	prior := agentMachineResolver
	agentMachineResolver = resolver
	t.Cleanup(func() { agentMachineResolver = prior })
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
			Damaged   bool   `json:"damaged"`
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

	// Another person signed in here, who has no ID yet, sees whose machine
	// it is and what gives them one.
	alice := signInAccount(t, ctx, hostedLoginOptionsOf(t, w, "alice@example.test"))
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
			Damaged   bool   `json:"damaged"`
		} `json:"person"`
		Organizations []string `json:"organizations"`
	}
	if exit != 0 || json.Unmarshal([]byte(out), &signedOut) != nil || signedOut.Person == nil || signedOut.Person.ID != alice.ID ||
		!signedOut.Person.SignedOut || signedOut.Person.Damaged || signedOut.Organizations == nil {
		t.Fatalf("aweb status --json signed out: exit %d, %s", exit, out)
	}
	// The printed step signs her in again.
	login := strings.Fields(loginStep(t, run))
	withStdin(t, "68195342\n", func() {
		if exit, out, errOut := run(login[1:]...); exit != 0 {
			t.Fatalf("%s: exit %d\n%s%s", strings.Join(login, " "), exit, out, errOut)
		}
	})
	if exit, out, _ := run("status"); exit != 0 || !strings.HasPrefix(out, "Signed in as alice@example.test.\n") {
		t.Fatalf("aweb status after signing in again: exit %d\n%s", exit, out)
	}

	// A session record that aweb auth login refuses to take up is damaged:
	// status says where the sign-in is kept and offers the other sign-ins.
	file := filepath.Join(alice.Home, "login.json")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// Each damage: a member login does not know, in an otherwise intact
	// profile, and an empty session record.
	for member, value := range map[string]any{"unexpected": true, "session": map[string]any{}} {
		var saved map[string]any
		if err := json.Unmarshal(raw, &saved); err != nil {
			t.Fatal(err)
		}
		saved[member] = value
		damaged, err := json.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		status("alice@example.test is in use on this computer, and its saved sign-in is damaged, so signing in again cannot recover it.\n" +
			"Organizations: none yet.\n" +
			"This machine was added by another person, who is not signed in on this computer.\n" +
			"The wake service is not installed.\n" +
			"Restore " + file + " from a backup. To see the other sign-ins on this computer, run:\n\n  aweb auth list\n")
		if exit, out, errOut := run("auth", "list"); exit != 0 || !strings.Contains(out, "alice@example.test") {
			t.Fatalf("%s: the printed step, aweb auth list: exit %d\n%s%s", member, exit, out, errOut)
		}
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

// loginStep is the command aweb status prints as the next step.
func loginStep(t *testing.T, run func(...string) (int, string, string)) string {
	t.Helper()
	exit, out, errOut := run("status")
	_, step, ok := strings.Cut(out, ":\n\n  ")
	if exit != 0 || !ok || !strings.HasPrefix(step, "aweb auth login ") {
		t.Fatalf("aweb status gives no login step: exit %d\n%s%s", exit, out, errOut)
	}
	return strings.TrimSuffix(step, "\n")
}

// withStdin runs f with the process's standard input reading text.
func withStdin(t *testing.T, text string, f func()) {
	t.Helper()
	in := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(in, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	previous := os.Stdin
	os.Stdin = file
	defer func() { os.Stdin = previous }()
	f()
}
