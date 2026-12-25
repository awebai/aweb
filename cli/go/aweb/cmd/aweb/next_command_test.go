//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// Somebody who made two organizations in the browser signs in on their
// computer and runs only what each command prints: the sign-in gives the
// command for each organization's directory, org create the one that adds
// the machine, and aweb status says the same step until each is done
// (aweb-fable a95127f8).
func TestEachCommandFromTheSignInNamesTheNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	h := &heldPersonService{t: t, person: w.person, resolver: teamServiceResolver}
	peer := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(peer.Close)
	h.origin = peer.URL
	h.invitations = awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "service-invitations")}
	h.issuance = awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "service-issuance")}
	acme := makeOnSiteHeld(t, ctx, w, h, "acme")
	// Of bobco they are a member only: somebody else made it and invited them.
	acmeListed, acmeMemberships := h.organizations, h.memberships
	bobco := makeOnSiteHeld(t, ctx, w, h, "bobco")
	member := siteOrganization(h, "bobco")
	member["teams"] = []any{"main:" + bobco.domain}
	delete(bobco.certificates, "admin:"+bobco.domain)
	maps.Copy(bobco.certificates, acmeMemberships)
	h.organizations = append(acmeListed, member)

	// Nobody has signed in on their computer. The stand-in signs with the
	// person's key from this home, so it stays, without the founder's sign-in.
	home, err := filepath.EvalSymlinks(os.Getenv("HOME"))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := awconfig.PathInUserState("selected-person", "selected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(selected); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	t.Chdir(home)
	noHomeSelected(t)
	run := func(typed string, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		root := newRootCommand(&out, &errOut)
		root.SetIn(strings.NewReader(typed))
		root.SetArgs(args)
		if err := root.ExecuteContext(ctx); err != nil {
			t.Fatalf("aweb %v: %v\n%s%s", args, err, out.String(), errOut.String())
		}
		return out.String()
	}
	login := []string{"auth", "login", "bea@example.test", "--service", peer.URL, "--registry", h.person.Person.RegistryURL}
	forAcme, forBobco := "mkdir -p ~/acme && cd ~/acme && aweb org create acme", "mkdir -p ~/bobco && cd ~/bobco && aweb org create bobco"
	if said, want := run("68195342\n", login...), "Signed in as bea@example.test.\n\nTo use "+acme.domain+" on this computer:\n\n  "+forAcme+"\n\nTo use "+bobco.domain+" on this computer:\n\n  "+forBobco+"\n"; said != want {
		t.Fatalf("the sign-in said %q, want %q", said, want)
	}
	status := func() string {
		t.Helper()
		var out, errOut bytes.Buffer
		if exit := runCLI([]string{"status"}, &out, &errOut); exit != 0 {
			t.Fatalf("aweb status: exit %d\n%s%s", exit, out.String(), errOut.String())
		}
		return out.String()
	}
	if said := status(); !strings.HasSuffix(said, "\nTo use "+acme.domain+" on this computer:\n\n  "+forAcme+"\n") || !strings.Contains(said, "If "+bobco.domain+" has no directory on this computer yet, run: "+forBobco+"\n") {
		t.Fatalf("aweb status before the directory:\n%s", said)
	}

	// The printed line, as their shell runs it: the directory, then aweb there.
	enter, create, _ := strings.Cut(forAcme, " && aweb ")
	where, err := exec.Command("sh", "-c", enter+" && pwd -P").Output()
	if err != nil {
		t.Fatal(err)
	}
	directory := strings.TrimSpace(string(where))
	if directory != filepath.Join(home, "acme") {
		t.Fatalf("the line leads to %s", directory)
	}
	t.Chdir(directory)
	said := run("", strings.Fields(create)...)
	if !strings.HasPrefix(said, acme.domain+" is in ~/acme.\n") {
		t.Fatalf("aweb org create acme said:\n%s", said)
	}
	next := regexp.MustCompile(`(?m)^  aweb (.*)$`).FindAllStringSubmatch(said, -1)
	if len(next) != 2 || next[0][1] != "machine add" || "aweb "+next[1][1] != foundercli.FirstAgentCommand() {
		t.Fatalf("aweb org create acme names %v next", next)
	}

	// From outside it, status knows the directory: it is acme's no more, and
	// bobco's line stays.
	t.Chdir(home)
	if said := status(); strings.Contains(said, forAcme) || !strings.HasSuffix(said, "\nTo use "+bobco.domain+" on this computer:\n\n  "+forBobco+"\n") {
		t.Fatalf("aweb status after acme's directory:\n%s", said)
	}
	if err := os.Mkdir(filepath.Join(home, "bobco"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(home, "bobco"))
	if said := run("", "org", "create", "bobco"); !strings.HasPrefix(said, bobco.domain+" is in ~/bobco.\n") || !strings.HasSuffix(said, "  aweb machine add\n\nThen start your first one:\n\n"+foundercli.FirstAgent()) {
		t.Fatalf("a member's aweb org create bobco said:\n%s", said)
	}
	t.Chdir(home)
	if said := status(); !strings.HasSuffix(said, "run this in your organization's directory:\n\n  aweb machine add\n") {
		t.Fatalf("aweb status with every directory there:\n%s", said)
	}
	// A sign-in after that has nothing to add; and a directory that is gone
	// is named again, for a machine too.
	if said := run("68195342\n", login...); said != "Signed in as bea@example.test.\n" {
		t.Fatalf("a sign-in with every directory there said %q", said)
	}
	if out, err := exec.Command("rm", "-rf", directory).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var answer struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal([]byte(run("68195342\n", append(login, "--json")...)), &answer); err != nil || answer.Next != forAcme {
		t.Fatalf("the sign-in's answer for a machine: %+v, %v", answer, err)
	}

	selection, err := personlocal.Selected()
	if err != nil {
		t.Fatal(err)
	}
	if added, err := executeHeldMachineAdd(ctx, selection, teamServiceResolver, io.Discard, 10*time.Millisecond); err != nil || added.Status != "added" {
		t.Fatalf("add the machine: %+v, %v", added, err)
	}
	if said := status(); strings.HasSuffix(said, forAcme+"\n") {
		t.Fatalf("aweb status goes on with the directory on an added machine:\n%s", said)
	}
}
