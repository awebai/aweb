package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// declaredPermanentAgent is an organisation's permanent agent, declared and
// applied by the commands a person runs (aweb-aegi.13, .3): the agent created
// in a directory of its own and signed for by its creator, admitted to its
// team, connected to the team's service, declared in aweb-org.yaml, and the
// definition applied. A second agent of the same team writes to it.
type declaredPermanentAgent struct {
	w        foundedWorld
	owner    personlocal.Selection
	soul     string
	team     string
	teamID   string
	name     string
	home     standinghome.Home
	identity awconfig.WorktreeIdentity
	sender   awconfig.WorktreeIdentity
	// The definition commit that was applied.
	commit string
	// aweb runs one command as the person does, in the organisation's
	// directory.
	aweb func(t *testing.T, args ...string) awebRun
}

// declarePermanentAgent walks the person's steps in w, whose directory is the
// working directory. aweb runs each command that needs no answer at a
// terminal; signing for the agent is asked of the founder, who says yes. The
// organisation gives its agents the capabilities defaults.
func declarePermanentAgent(t *testing.T, ctx context.Context, w foundedWorld, soul string, aweb func(t *testing.T, args ...string) awebRun, defaults ...string) declaredPermanentAgent {
	t.Helper()
	o := foundedOrg{w}
	resolver := w.stack.TXTResolver()
	owner, _ := selectedFounder(t, w)
	d := declaredPermanentAgent{w: w, owner: owner, soul: soul, team: "crew", name: "librarian", aweb: aweb}
	d.teamID = awid.BuildTeamID(w.domain, d.team)
	answer := func(step string, run awebRun, into any) {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("%s: exit %d\n%s%s", step, run.exit, run.stdout, run.stderr)
		}
		if into != nil {
			if err := json.Unmarshal(run.stdout, into); err != nil {
				t.Fatalf("%s: %v in %s", step, err, run.stdout)
			}
		}
	}

	// The team, served by the organisation's service, and mail for the
	// organisation's addresses delivered there.
	o.createTeam(t, d.team)
	if err := serveTeam(ctx, d.teamID, w.stack.ServerURL, false, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("serve the team: %v", err)
	}
	answer("set the delivery origin", aweb(t, "org", "set-delivery-origin", "--domain", w.domain,
		"--origin", strings.TrimSuffix(w.stack.ServerURL, "/api"), "--founder-home", w.home, "--json"), nil)

	// The declaration, committed. The plan names the agent's creation.
	definition := fmt.Sprintf("organization: %s\nteams:\n  admin: {}\n  main: {}\n  %s:\n    souls: [%s]\n    machines: {build-1: {}}\n    permanent-agents:\n      %s: {soul: %s, owner: %s}\n"+
		"    automations:\n      nightly: {permanent-agent: %s, runs: build-1, schedule: \"0 3 * * *\"}\n"+
		"      desk: {permanent-agent: %s, runs: build-1}\n",
		w.domain, d.team, soul, d.name, soul, owner.ID, d.name, d.name)
	if len(defaults) > 0 {
		definition = strings.Replace(definition, "\nteams:\n", "\ndefaults: { capabilities: ["+strings.Join(defaults, ", ")+"] }\nteams:\n", 1)
	}
	writeFileMode(t, filepath.Join(w.directory, "aweb-org.yaml"), definition, 0o644)
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", w.directory, "-c", "user.name=journey", "-c", "user.email=journey@example.test"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if _, err := os.Stat(filepath.Join(w.directory, ".git")); err != nil {
		git("init", "-q")
	}
	git("add", "aweb-org.yaml")
	git("commit", "-q", "-m", "declare the librarian")
	d.commit = git("rev-parse", "HEAD")
	if plan, err := o.plan(t); err == nil || !strings.Contains(err.Error(), "aweb spawn "+soul+" --team "+d.team+" --permanent "+d.name) {
		t.Fatalf("the plan before the agent exists: %q, %v", plan, err)
	}

	// Each agent: created and signed for in one command by the person at the
	// terminal, admitted by address, its certificate fetched by the command
	// the admission prints, and connected to the team's service.
	person := noKeychain(t, owner.ID, owner.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	asked := 0
	person.Confirm = func(string) (bool, error) { asked++; return true, nil }
	member := func(name string) (standinghome.Home, awconfig.WorktreeIdentity) {
		t.Helper()
		fresh := freshHome(t)
		create := func(ctx context.Context) (idCreateOutput, error) {
			return executeIDCreate(ctx, fresh, idCreateRequest{Name: name, Domain: w.domain, FounderHome: w.home, Resolver: resolver})
		}
		created, err := createAndSign(ctx, fresh, name, w.domain, create, person, resolver)
		if err != nil || created.HumanID != owner.ID || created.Unsigned != "" {
			t.Fatalf("create %s and sign for it: %+v, %v", name, created, err)
		}
		var admitted teamAddMemberOutput
		answer("admit "+name, aweb(t, "id", "team", "add-member", "--namespace", w.domain, "--team", d.team,
			"--member", created.Address, "--founder-home", w.home, "--json"), &admitted)
		fetch := strings.Fields(admitted.FetchCommand)
		if len(fetch) < 2 || fetch[0] != "aweb" {
			t.Fatalf("the admission names no fetch command: %+v", admitted)
		}
		answer(name+" fetches its certificate", aweb(t, append(append([]string{"--identity-home", fresh.Root}, fetch[1:]...), "--json")...), nil)
		answer(name+" connects", aweb(t, "--identity-home", fresh.Root, "team", "connect", "--json"), nil)
		identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(fresh.Root, "identity.yaml"))
		if err != nil || identity.StableID != created.DIDAW || identity.Address != created.Address {
			t.Fatalf("%s's identity: %+v, %v", name, identity, err)
		}
		return resolvedHome(t, fresh.Root), *identity
	}
	d.home, d.identity = member(d.name)
	var senderHome standinghome.Home
	senderHome, d.sender = member("scribe")
	if asked != 2 {
		t.Fatalf("the person was asked %d times for two agents", asked)
	}
	d.aweb = func(t *testing.T, args ...string) awebRun {
		t.Helper()
		if len(args) > 0 && args[0] == "as-sender" {
			args = append([]string{"--identity-home", senderHome.Root}, args[1:]...)
		}
		return aweb(t, args...)
	}

	// The admin applies the definition: it signs the definition only.
	if applied, err := o.apply(t, w.home); err != nil {
		t.Fatalf("apply: %q, %v", applied, err)
	}
	published := o.published(t)
	if published["definition_commit"] != d.commit {
		t.Fatalf("applied from %v, not the commit %s", published["definition_commit"], d.commit)
	}
	return d
}

// send writes to the permanent agent's address from its teammate.
func (d declaredPermanentAgent) send(t *testing.T, body string, conversation string) sendAnswer {
	t.Helper()
	args := []string{"as-sender", "mail", "send", "--plaintext", "--body", body, "--json"}
	if conversation == "" {
		args = append(args, "--to-address", d.identity.Address, "--subject", "For the librarian")
	} else {
		args = append(args, "--conversation-id", conversation)
	}
	return decodeSend(t, d.aweb(t, args...))
}

// The steps before a launch, by the commands a person runs, leave what the
// launch reads (permanent_run.go prepare): the applied record names the agent
// and its owner in the team, the agent's own directory holds its current
// membership and its team's service, the owner holds theirs, and mail written
// to the agent's address before any run waits for it.
func TestPermanentAgentIsDeclaredByOrdinaryCommands(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	aweb := func(t *testing.T, args ...string) awebRun {
		t.Helper()
		cmd := exec.CommandContext(ctx, self, args...)
		cmd.Dir = org.directory
		cmd.Env = append(callerEnvironment(), clientZoneEnv+"="+org.stack.zoneAddress())
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
			t.Fatalf("run aweb %v: %v", args, err)
		}
		return awebRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: cmd.ProcessState.ExitCode()}
	}
	d := declarePermanentAgent(t, ctx, org.foundedWorld, "oats.framework/aweb-agent", aweb)

	owner := permanentRunOwner{resolver: resolver, actorDID: d.owner.ID}
	binding, err := owner.readApplied(ctx, permanentRunDeclaration{
		Organization: org.domain, TeamID: d.teamID, Name: d.name, Soul: d.soul, OwnerDID: d.owner.ID,
	})
	if err != nil || binding.ResidentDID != d.identity.StableID || binding.Address != d.identity.Address || binding.DefinitionCommit != d.commit {
		t.Fatalf("the applied declaration, as the launch reads it: %+v, %v", binding, err)
	}
	key := permanentResidentKey{identity: d.identity.StableID, team: d.teamID}
	signed, err := resolvePermanentResident(ctx, func(want permanentResidentKey) (permanentResidentLocator, bool) {
		return permanentResidentLocator{home: d.home, owner: d.owner.ID}, want == key
	}, key, d.owner.ID, resolver)
	if err != nil || signed.Base != org.stack.ServerURL || signed.Certificate.MemberDIDAW != d.identity.StableID {
		t.Fatalf("the agent's standing, as the launch reads it: %+v, %v", signed, err)
	}
	person, err := loadHumanParent(d.owner.Domain, d.owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readPersonMembership(person, d.teamID); err != nil {
		t.Fatalf("the owner's own membership of the agent's team: %v", err)
	}

	const body = "Written before any run"
	sent := d.send(t, body, "")
	var inbox awid.InboxResponse
	run := d.aweb(t, "--identity-home", d.home.Root, "mail", "inbox", "--show-all", "--json")
	if run.exit != 0 || json.Unmarshal(run.stdout, &inbox) != nil {
		t.Fatalf("the agent's inbox: exit %d\n%s%s", run.exit, run.stdout, run.stderr)
	}
	got := message(t, inbox, sent.MessageID)
	if got.VerificationStatus != awid.Verified || got.Body != body || got.FromStableID != d.sender.StableID ||
		got.ToStableID != d.identity.StableID || got.ToAddress != d.identity.Address {
		t.Fatalf("mail to the agent's address: %+v", got)
	}
}
