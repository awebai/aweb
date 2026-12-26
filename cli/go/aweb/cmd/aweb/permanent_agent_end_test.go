package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// A person ends their permanent agent by one yes: its ID, its place in its
// team, its address, its entry in the file with the automations that run it,
// and its home here. The other agent stays as it is, and the name is free. On a
// computer without the organization's key the ID ends all the same, and the same
// command goes on where the key is.
func TestAPersonEndsAPermanentAgentForGood(t *testing.T) {
	w := newMakerWorld(t)
	org, ctx, resolver := w.org, t.Context(), w.org.stack.TXTResolver()
	deliverHere(t, org)
	const automations = "    machines: {build-1: {}}\n    automations:\n      desk: {permanent-agent: librarian, runs: build-1}\n"
	w.declare(automations, "librarian", "scribe")
	w.commit()
	for _, name := range []string{"librarian", "scribe"} {
		if said, err := w.start(name); err != nil {
			t.Fatalf("make %s: %q, %v", name, said, err)
		}
	}
	librarian, scribe := w.startable("librarian").ResidentDID, w.startable("scribe").ResidentDID

	end := func(name string) (string, error) {
		t.Helper()
		definition, problems, err := readOrgDefinition(ctx)
		if err != nil || len(problems) > 0 {
			t.Fatalf("read the file: %v, %v", problems, err)
		}
		var out bytes.Buffer
		w.asked = 0
		err = permanentAgentEnder{resolver: resolver, person: w.maker.person, out: &out, command: []string{"aweb", "retire", name, "--for-good"}}.end(ctx, definition, name)
		return out.String(), err
	}
	file := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(org.directory, orgDefinitionFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	record := func() *orgPlan {
		t.Helper()
		record, err := readOrgRecord(ctx, resolver, org.domain)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	live := func(did string) bool {
		t.Helper()
		at := record()
		_, head, err := liveMachineCertificate(ctx, at.client, at.registryURL, did)
		if err != nil {
			t.Fatal(err)
		}
		return head != ""
	}
	member := func(did string) bool {
		t.Helper()
		certificate, err := certificateIn(ctx, founderTeamController(org.home, resolver), org.domain, "crew", did)
		if err != nil {
			t.Fatal(err)
		}
		return certificate != ""
	}
	holder := func(name string) string {
		t.Helper()
		at := record()
		address, err := namespaceAddress(ctx, at.client, at.registryURL, org.domain, name, nil)
		if registryHasNo(err) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return address.DIDAW
	}

	// Only the person it answers to, at their terminal, and only a permanent agent.
	before := file()
	t.Setenv(agentRuntimeMarkers[0], "1")
	if _, err := end("librarian"); refusalCode(err) != "person_required" || w.asked != 0 {
		t.Fatalf("in an agent's session: %v", err)
	}
	t.Setenv(agentRuntimeMarkers[0], "")
	w.present = false
	if _, err := end("librarian"); refusalCode(err) != "person_required" {
		t.Fatalf("with nobody at a terminal: %v", err)
	}
	w.present = true
	if _, err := end("nobody"); refusalCode(err) != "permanent_agent_unknown" || w.asked != 0 {
		t.Fatalf("a name that nobody has: %v", err)
	}
	w.yes = false
	if _, err := end("librarian"); refusalCode(err) != "permanent_agent_not_ended" {
		t.Fatalf("after a no: %v", err)
	}
	for _, says := range []string{"End " + org.domain + "/librarian for good? This can't be undone.", "nobody can write to it any more", "Its automations end with it: desk.", "I take it out of aweb-org.yaml, commit just that, and apply the file to " + org.domain} {
		if !strings.Contains(w.question, says) {
			t.Fatalf("the question doesn't say %q:\n%s", says, w.question)
		}
	}
	if file() != before || !live(librarian) || !member(librarian) || holder("librarian") != librarian {
		t.Fatal("a refusal or a no changed something")
	}

	// The organization's key is on another computer: the ID ends, and the
	// command says what is left.
	w.yes = true
	away := org.home + "-away"
	if err := os.Rename(org.home, away); err != nil {
		t.Fatal(err)
	}
	said, err := end("librarian")
	if refusalCode(err) != "organization_key_elsewhere" || !strings.Contains(said, "It can do nothing more, on any computer.") {
		t.Fatalf("without the organization's key: %q, %v", said, err)
	}
	if live(librarian) || holder("librarian") != librarian || file() != before {
		t.Fatal("without the organization's key: the ID stands, or something else changed")
	}
	if err := os.Rename(away, org.home); err != nil {
		t.Fatal(err)
	}

	// The same command goes on, and leaves the other agent as it is.
	said, err = end("librarian")
	if err != nil || !strings.Contains(said, org.domain+"/librarian is ended for good.") {
		t.Fatalf("end it: %q, %v", said, err)
	}
	if member(librarian) || holder("librarian") != "" || recordNames(record().current, awid.BuildTeamID(org.domain, "crew"), librarian) {
		t.Fatalf("it is still a member, at its address or in the applied file: %q", said)
	}
	if now := file(); strings.Contains(now, "librarian") || strings.Contains(now, "desk") || !strings.Contains(now, "scribe: {soul:") || definitionCommit(ctx, []byte(now)) == nil {
		t.Fatalf("the file, or its commit:\n%s", now)
	}
	if _, err := keptResidentHome(librarian); refusalCode(err) != "permanent_resident_unknown" {
		t.Fatalf("where its home is, is still kept: %v", err)
	}
	root, err := awconfig.PathInUserState("permanent-agents", "homes", org.domain, "librarian")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("its keys are still at %s: %v", root, err)
	}
	if !live(scribe) || w.startable("scribe").ResidentDID != scribe {
		t.Fatal("the other agent changed")
	}
	if _, err := end("librarian"); refusalCode(err) != "permanent_agent_unknown" || w.asked != 0 {
		t.Fatalf("the same command once more: %v", err)
	}

	// The name is free, for an agent with an ID of its own.
	w.declare("    machines: {build-1: {}}\n", "librarian", "scribe")
	w.commit()
	if said, err := w.start("librarian"); err != nil {
		t.Fatalf("a new agent of that name: %q, %v", said, err)
	}
	if fresh := w.startable("librarian").ResidentDID; fresh == librarian || holder("librarian") != fresh {
		t.Fatalf("the new agent is %s, and the ended one was %s", fresh, librarian)
	}
}
