package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// TestMachineCheckSaysWhoAMachineAnswersTo: at a real registry, only the
// machine's own key names its person.
func TestMachineCheckSaysWhoAMachineAnswersTo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, machineID, _ := w.machineUnderPerson(t, ctx)
	record, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(machine.Root, standinghome.IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	// The records of the test's domains name no registry, so it is named here.
	check := func(key, domain string) whoAnswer {
		return executeMachineCheck(ctx, machineID, key, domain, verifyOptions{RegistryURL: w.Stack.RegistryURL, TXTResolver: w.Resolver})
	}
	valid := func(answer whoAnswer) bool { return answer.IdentityValid != nil && *answer.IdentityValid }

	answer := check(record.DID, w.Domain)
	if !valid(answer) || answer.Outcome != "nearest_human" || answer.HumanID == nil || *answer.HumanID != w.Person.StableID || answer.Kind == nil || *answer.Kind != "agent" || answer.Domain != w.Domain {
		t.Errorf("the machine: %+v; want it to answer to %s in %s", answer, w.Person.StableID, w.Domain)
	}
	if answer := check(didOf(newKey(t)), w.Domain); valid(answer) || answer.HumanID != nil || answer.Reason != "subject_mismatch" {
		t.Errorf("another key: %+v", answer)
	}
}

// TestMachineCheckOnTheCommandLine: what cannot be read ends with 2 and says
// so in its JSON, and so does a machine that is not named.
func TestMachineCheckOnTheCommandLine(t *testing.T) {
	previous := teamServiceResolver
	teamServiceResolver = failingTXTResolver{}
	t.Cleanup(func() { teamServiceResolver = previous })
	key := newKey(t)
	id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"machine", "check", "--id", id, "--key", didOf(key), "--domain", "example.com", "--json"}, &stdout, &stderr)
	var answer whoAnswer
	if err := json.NewDecoder(&stdout).Decode(&answer); err != nil || exit != 2 || answer.ID != id || answer.Outcome != "unavailable" || answer.HumanID != nil {
		t.Errorf("no DNS: exit %d, %v, %+v, %s", exit, err, answer, stderr.String())
	}
	if exit := runCLI([]string{"machine", "check", "--id", id, "--key", didOf(key)}, &stdout, &stderr); exit != 2 {
		t.Errorf("no domain: exit %d, want 2", exit)
	}
}
