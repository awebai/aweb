//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// runTyping runs aweb with args at a real terminal, where a person types
// typed; without it nobody is there. It answers the exit code, standard
// output and standard error.
func runTyping(t *testing.T, ctx context.Context, typed string, args ...string) (int, string, string) {
	t.Helper()
	noHomeSelected(t)
	var out, errOut bytes.Buffer
	root := newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(""))
	if typed != "" {
		ptmx, tty, err := pty.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer ptmx.Close()
		defer tty.Close()
		if _, err := io.WriteString(ptmx, typed); err != nil {
			t.Fatal(err)
		}
		root.SetIn(tty)
	}
	root.SetArgs(args)
	exit := 0
	if err := root.ExecuteContext(ctx); err != nil {
		exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, false)
	}
	return exit, out.String(), errOut.String()
}

const goOn = "Press Enter to go on, or n to stop: "

// Somebody with an account and no ID makes an organization: before their
// key becomes their ID's, aweb says what losing it means and that the
// browser is the other way. They stop, with nothing asked of the service;
// they begin in the browser, where the service holds their key; and the
// same command goes on from there, to a machine of theirs (aweb-fable
// 4d8c9569).
func TestAPersonWhoStopsBeforeTheirOwnKeyGoesOnFromTheBrowser(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	h := &heldPersonService{t: t, person: w.person, resolver: teamServiceResolver, nobodyYet: true}
	peer := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(peer.Close)
	h.origin = peer.URL
	h.invitations = awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "service-invitations")}
	h.issuance = awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "service-issuance")}
	signInAccount(t, ctx, founderauth.Options{Origin: peer.URL, Address: "bea@example.test", Registry: h.person.Person.RegistryURL,
		IssuerDomain: h.person.Domain, Resolver: teamServiceResolver, Client: peer.Client()})

	directory := canonicalDir(t)
	t.Chdir(directory)
	notice := foundercli.AccountKeyNotice(peer.URL)
	// The stand-in fails the test on any instruction: none is sent.
	exit, out, errOut := runTyping(t, ctx, "n\n", "org", "create", "acme")
	if exit == 0 || errOut != "\n"+notice.Loss+"\n"+notice.Other+"\n\n"+goOn+"Stopped. Nothing was made.\n" {
		t.Fatalf("stopping before the key: exit %d\n%s\n%s", exit, out, errOut)
	}
	if left, err := os.ReadDir(directory); err != nil || len(left) != 0 {
		t.Fatalf("a stopped creation left %v, %v", left, err)
	}
	if selection, err := personlocal.SignedIn(); err != nil || selection.ID != "" {
		t.Fatalf("who is signed in after stopping: %+v, %v", selection, err)
	}

	// In the browser they sign in with the same address and make it there.
	h.mu.Lock()
	h.nobodyYet = false
	h.mu.Unlock()
	makeOnSiteHeld(t, ctx, w, h, "acme")
	if exit, out, errOut := runTyping(t, ctx, "", "org", "create", "acme"); exit != 0 || !strings.Contains(out, " is in "+directory+".\n") || strings.Contains(out+errOut, notice.Loss) {
		t.Fatalf("aweb org create after the browser: exit %d\n%s\n%s", exit, out, errOut)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.ID != h.person.Person.StableID {
		t.Fatalf("the person in use after the browser: %+v, %v", selection, err)
	}
	if added, err := executeHeldMachineAdd(ctx, selection, teamServiceResolver, io.Discard, 10*time.Millisecond); err != nil || added.Status != "added" || added.HumanID != selection.ID {
		t.Fatalf("add the machine: %+v, %v", added, err)
	}
}

// Enter goes on; with nobody there the creation goes on by itself, having
// said what losing the key means, on standard error or, for a machine, in
// its answer; and once the key is the ID's it is not said again.
func TestAFirstOrganisationSaysWhatLosingTheKeyMeansOnce(t *testing.T) {
	for name, c := range map[string]struct {
		typed string
		json  bool
	}{"Enter": {"\n", false}, "nobody there": {"", false}, "nobody there, for a machine": {"", true}} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			w := newFoundedWorld(t, ctx)
			previous := teamServiceResolver
			teamServiceResolver = w.person.Resolver
			t.Cleanup(func() { teamServiceResolver = previous })
			_, o := newHostedIssuer(t, w)
			signInAccount(t, ctx, o)
			atTerminal(t, errors.New("nobody is asked to sign"))
			t.Chdir(canonicalDir(t))
			args := []string{"org", "create", "alice"}
			if c.json {
				args = append(args, "--json")
			}
			notice := foundercli.AccountKeyNotice(o.Origin)
			said := map[string]string{"\n": "\n" + notice.Loss + "\n" + notice.Other + "\n\n" + goOn, "": notice.Loss + "\n"}[c.typed]
			if c.json {
				said = ""
			}
			exit, out, errOut := runTyping(t, ctx, c.typed, args...)
			if exit != 0 || !strings.HasPrefix(errOut, said) || strings.Count(errOut, notice.Loss) != strings.Count(said, notice.Loss) {
				t.Fatalf("exit %d\n%s\n%s", exit, out, errOut)
			}
			// While the service sets it up, it says so once, and a machine isn't told.
			waits := map[bool]int{false: 1}[c.json]
			if strings.Count(errOut, "Setting up alice.") != waits || strings.Count(errOut, ". This can take a minute.\n") != waits || strings.Contains(out, "Setting up") {
				t.Fatalf("what it says while it waits:\n%s\n%s", out, errOut)
			}
			var answer struct {
				Status    string `json:"status"`
				KeyNotice string `json:"key_notice"`
			}
			if c.json && (json.Unmarshal([]byte(out), &answer) != nil || answer.Status != "created" || answer.KeyNotice != notice.Loss) {
				t.Fatalf("the answer for a machine: %s", out)
			}
			if exit, out, errOut := runTyping(t, ctx, "", args...); exit != 0 || strings.Contains(out+errOut, "If you lose it") || strings.Contains(out+errOut, "Setting up") {
				t.Fatalf("the same command again: exit %d\n%s\n%s", exit, out, errOut)
			}
		})
	}
}

// Stopping before a key makes none: on an own domain no file of it is
// there, and no person's key is asked a passphrase or put in the keychain.
func TestStoppingBeforeAnOwnKeyMakesNone(t *testing.T) {
	home := canonicalDir(t)
	t.Setenv("HOME", home)
	t.Chdir(canonicalDir(t))
	keys := filepath.Join(home, ".config", "aw", "founder", "acme.example")
	prepare := []string{"org", "prepare", "acme.example"}
	exit, out, errOut := runTyping(t, t.Context(), "n\n", prepare...)
	if made, _ := filepath.Glob(filepath.Join(keys, "*.key")); exit == 0 || len(made) != 0 || !strings.Contains(errOut, foundercli.DomainKeyNotice(keys, false).Loss) {
		t.Fatalf("stopping: exit %d, keys %v\n%s\n%s", exit, made, out, errOut)
	}
	exit, out, errOut = runTyping(t, t.Context(), "\n", prepare...)
	if made, _ := filepath.Glob(filepath.Join(keys, "*.key")); exit != 0 || len(made) != 3 {
		t.Fatalf("going on: exit %d, keys %v\n%s\n%s", exit, made, out, errOut)
	}

	h := newHumanInitHarness(t)
	h.stop = errors.New("stopped")
	if _, err := h.run(humanPassphrase, humanPassphrase); !errors.Is(err, h.stop) || len(h.prompts) != 0 || len(h.records()) != 0 {
		t.Fatalf("stopping before a person's key: %v, %d prompts, %d records", err, len(h.prompts), len(h.records()))
	}
}
