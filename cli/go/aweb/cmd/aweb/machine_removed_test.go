package main

import (
	"bytes"
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// removeThisMachineElsewhere ends this computer's ID at its registry, as its
// person does on Home, and leaves the computer's own files as they are.
func removeThisMachineElsewhere(t *testing.T, ctx context.Context, resolver awid.TXTResolver) {
	t.Helper()
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil || chain == nil {
		t.Fatalf("this machine's chain: %v, %v", chain, err)
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(resolver, identity.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	head, err := checked.Leaf().CertificateID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, identity.RegistryURL, checked.Leaf().Domain(), checked.Leaf().ID(), awid.KeySigner(key), &head, nil); err != nil {
		t.Fatalf("end this machine's ID: %v", err)
	}
}

// A computer that its person removed elsewhere says so, and one yes adds it
// again under a new ID. A no changes nothing. A registry that does not
// answer is never taken for a removal (aweb-aeld.150).
func TestARemovedMachineIsAddedAgainWithOneYes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	prior := agentMachineResolver
	agentMachineResolver = resolver
	t.Cleanup(func() { agentMachineResolver = prior })
	selection, _ := selectedFounder(t, w)
	t.Chdir(canonicalDir(t))
	var asked []string
	person := func(yes bool) *personSelection {
		asked = nil
		p := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
		p.Terminal = func() error { return nil }
		p.Confirm = func(question string) (bool, error) {
			asked = append(asked, question)
			return yes, nil
		}
		return p
	}
	status := func() string {
		t.Helper()
		var out, errOut bytes.Buffer
		if exit := runCLI([]string{"status"}, &out, &errOut); exit != 0 {
			t.Fatalf("aweb status: exit %d\n%s%s", exit, out.String(), errOut.String())
		}
		return out.String()
	}
	first, err := executeMachineAdd(ctx, person(true), selection.Registry, resolver)
	if err != nil || first.Status != "added" {
		t.Fatalf("add: %+v, %v", first, err)
	}

	removeThisMachineElsewhere(t, ctx, resolver)
	if said := status(); !strings.Contains(said, "This computer was removed from your account.\n") || strings.Contains(said, "is added") ||
		!strings.HasSuffix(said, "To add it again, run this in your organization's directory:\n\n  aweb machine add\n") {
		t.Fatalf("status of a removed computer: %q", said)
	}

	const question = "This computer was removed from your account. Adding it again replaces its old ID with a new one.\n\n" +
		"Agents on it act for you. aweb also runs in the background so mail reaches them, and Claude Code will trust their folders.\n\n" +
		"Add this computer again? [y/N] "
	if out, err := executeMachineAdd(ctx, person(false), selection.Registry, resolver); err == nil || !strings.HasPrefix(err.Error(), "This computer wasn't added.") || !slices.Equal(asked, []string{question}) {
		t.Fatalf("a no: %+v, %v, asked %q", out, err, asked)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err != nil {
		t.Fatalf("a no changed the computer: %v", err)
	}

	again, err := executeMachineAdd(ctx, person(true), selection.Registry, resolver)
	if err != nil || again.Status != "added" || again.HumanID != selection.ID || again.ID == first.ID || !slices.Equal(asked, []string{question}) {
		t.Fatalf("add it again: %+v, %v, asked %q", again, err, asked)
	}
	if said := status(); !strings.Contains(said, "This machine is added, for ") {
		t.Fatalf("status once it is added again: %q", said)
	}

	// A registry that does not answer in time says nothing of a removal, and
	// nothing is asked or cleared.
	late, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	if machine, err := thisMachine(late); err != nil || machine.State != "unknown" || machine.ID != again.ID {
		t.Fatalf("this computer with no answer: %+v, %v", machine, err)
	}
	if out, err := executeMachineAdd(late, person(true), selection.Registry, resolver); err == nil || len(asked) != 0 {
		t.Fatalf("an add with no answer: %+v, asked %q", out, asked)
	}
}

// A registry that was changed or set back doesn't know a computer that may be
// right: a no leaves every file of it as it was, and only a yes makes it anew.
func TestAComputerTheRegistryDoesNotKnowIsClearedOnAYesAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection, _ := selectedFounder(t, w)
	t.Chdir(canonicalDir(t))
	var asked []string
	person := func(yes bool) *personSelection {
		asked = nil
		p := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
		p.Terminal = func() error { return nil }
		p.Confirm = func(question string) (bool, error) {
			asked = append(asked, question)
			return yes, nil
		}
		return p
	}
	// The person's certificate for this computer, never registered.
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := machineIdentity(ctx, root, selection.Registry, resolver)
	if err != nil {
		t.Fatal(err)
	}
	issuer := issuerSelection{Person: person(true)}
	request, err := machineRequest(ctx, resolvedHome(t, root), id, key, issuer, resolver)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := approveIDChild(ctx, issuer, request, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := awid.DecodeIDCertificateResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveInstalledIDChain(root, response.Chain().Bundle()); err != nil {
		t.Fatal(err)
	}
	if owner, err := installedMachineOwner(ctx, resolver); err != nil || owner.reason != awid.IDRefusalUnregisteredIdentity {
		t.Fatalf("the registry's answer, want %s: %+v, %v", awid.IDRefusalUnregisteredIdentity, owner, err)
	}
	files := func() map[string]string {
		t.Helper()
		found := map[string]string{}
		if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			found[path] = string(data)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}

	before := files()
	if out, err := executeMachineAdd(ctx, person(false), selection.Registry, resolver); err == nil || !strings.HasPrefix(err.Error(), "This computer wasn't added.") ||
		len(asked) != 1 || !strings.HasPrefix(asked[0], "The registry doesn't know this computer. Adding it again ") {
		t.Fatalf("a no: %+v, %v, asked %q", out, err, asked)
	}
	if after := files(); !maps.Equal(after, before) {
		t.Fatalf("a no changed the computer's files: %d of them, then %d", len(before), len(after))
	}
	again, err := executeMachineAdd(ctx, person(true), selection.Registry, resolver)
	if err != nil || again.Status != "added" || again.ID == id || again.HumanID != selection.ID || len(asked) != 1 {
		t.Fatalf("a yes: %+v, %v, asked %q", again, err, asked)
	}
}

// What becomes of the agents that ran on it is said where there are any, by
// the machine that signed for each; a permanent agent is not the computer's.
func TestTheQuestionToAddAComputerAgainInWords(t *testing.T) {
	agent := func(name, kind, issuer string) map[string]any {
		return map[string]any{"instance": name, "capabilityMeta": map[string]any{"aweb.messaging": map[string]any{
			"kind": kind, "binding": map[string]any{"issuer": map[string]any{"id": issuer}}}}}
	}
	useFramework(t, frameworktest.Write(t, removedMachineOats(t, []map[string]any{
		agent("helper-1", "", "did:aw:old"), agent("librarian", permanentRunKind, ""), agent("elsewhere-1", "", "did:aw:other"),
	})))
	t.Chdir(canonicalDir(t))
	if ordinary, permanent := agentsOfMachine(t.Context(), "did:aw:old"); ordinary != nil || permanent != nil {
		t.Fatalf("outside an organization's directory: %q, %q", ordinary, permanent)
	}
	writeFileMode(t, "aweb-org.yaml", "organization: example.test\n", 0o644)
	ordinary, permanent := agentsOfMachine(t.Context(), "did:aw:old")
	if !slices.Equal(ordinary, []string{"helper-1"}) || !slices.Equal(permanent, []string{"librarian"}) {
		t.Fatalf("the agents of the old ID: %q, %q", ordinary, permanent)
	}
	const (
		removed = "This computer was removed from your account. Adding it again replaces its old ID with a new one.\n\n"
		ask     = "Add this computer again? [y/N] "
	)
	me := personlocal.Selection{ID: "did:aw:me"}
	own := whyAddedAgain(machineOwner{Selection: me, reason: awid.IDRefusalRevoked}, me.ID)
	for reason, want := range map[awid.IDRefusal]string{
		awid.IDRefusalUnregisteredIdentity: "The registry doesn't know this computer.",
		awid.IDRefusalUnregisteredParent:   "The registry doesn't know this computer.",
		awid.IDRefusalParentRevoked:        "The ID of the person who added this computer has ended.",
		awid.IDRefusalRootReplaced:         "The ID of the person who added this computer has ended.",
	} {
		if got := whyAddedAgain(machineOwner{Selection: me, reason: reason}, me.ID); got != want {
			t.Errorf("%s: %q, want %q", reason, got, want)
		}
	}
	for want, got := range map[string]string{
		removed + "You can't restart helper-1, which ran here. Its notes and files stay in its folder. You can start a new agent.\n\n" +
			"You can restart librarian after you add this computer again.\n\nYou'll confirm in your browser next.\n\n" + ask: addAgainQuestion(own, ordinary, permanent, "", true),
		removed + "You can't restart ordinary agents that ran here. Their notes and files stay in their folders. You can start new agents.\n\n" +
			"You can restart your permanent agents after you add this computer again.\n\n" + ask: addAgainQuestion(own, []string{"a", "b"}, []string{"c", "d"}, "", false),
		"This computer was removed. Adding it again replaces its old ID with a new one.\n\n" + ask: addAgainQuestion(whyAddedAgain(machineOwner{Selection: me, reason: awid.IDRefusalRevoked}, "did:aw:you"), nil, nil, "", false),
	} {
		if got != want {
			t.Errorf("asked %q, want %q", got, want)
		}
	}
}
