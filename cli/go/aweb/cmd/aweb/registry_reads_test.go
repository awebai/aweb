package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// registryRequests is what the stack's registries were asked: every request
// they received, in order, as "METHOD route". The server's poll of the
// revocation feed is left out: it runs on the server's clock, whatever the
// members do.
type registryRequests struct{ receipts string }

const (
	revocationFeed = "/v1/revocation-feed"
	statusRead     = "POST /v1/id-certificates/status"
)

// routeParts are the parts of a registry path that name one identity, team
// or certificate rather than a route.
var routeParts = regexp.MustCompile(`(/v1/did/|/v1/namespaces/|/teams/|/certificates/|/addresses/)[^/]+`)

// since is the requests after the first n the registries received.
func (r registryRequests) since(t *testing.T, n int) []string {
	t.Helper()
	raw, err := os.ReadFile(r.receipts)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var found []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var request struct{ Service, Method, Path string }
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &request); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if (request.Service == "registry" || request.Service == "team_registry") && request.Path != revocationFeed {
			found = append(found, request.Method+" "+routeParts.ReplaceAllString(request.Path, "$1{}"))
		}
	}
	return found[min(n, len(found)):]
}

// receiving fails t unless the registries' requests are being recorded, once
// t has set up what it measures: setting that up asks them.
func (r registryRequests) receiving(t *testing.T) {
	t.Helper()
	if len(r.since(t, 0)) == 0 {
		t.Fatal("no registry request was recorded")
	}
}

// startStep is one command of an agent's start and what it asked.
type startStep struct {
	Step     string `json:"step"`
	Requests []string
	From, To int
}

// startScript runs the messaging capability's own start of a seat, with its
// commands run by the client, and reports each command with how many lines
// the registry's receipts held before and after it.
const startScript = `
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
const { module, receipts, env } = JSON.parse(process.env.AWEB_TEST_START);
const { startSeat } = await import(module);
const lines = () => { try { return readFileSync(receipts, "utf8").split("\n").filter((l) => /"service": "(team_)?registry"/.test(l) && !l.includes("/v1/revocation-feed")).length; } catch { return 0; } };
const steps = [];
const run = ([client, ...args], { timeoutMs }) => {
  const from = lines();
  const done = spawnSync(client, args, { encoding: "utf8", timeout: timeoutMs });
  const words = args.filter((a, i) => !a.startsWith("-") && !(args[i - 1] ?? "").startsWith("--"));
  const file = args[args.indexOf("--expected-binding-file") + 1];
  let stage = "";
  if (words.includes("preflight")) { const input = JSON.parse(readFileSync(file, "utf8")); stage = " " + (input.stage ?? input.mode); }
  steps.push({ step: words.join(" ").replace(/did:\S+|\/\S+|\b[0-9a-f]{8}-[0-9a-f-]{27}\b/g, "").trim() + stage, from, to: lines(), stderr: done.stderr });
  let json; try { json = JSON.parse(done.stdout); } catch {}
  return { status: done.status, json, stdout: done.stdout };
};
const result = startSeat({ env, run, publish: () => {} });
console.log(JSON.stringify({ result, steps }));
`

// startAgent starts an agent's seat in w through the capability's own start
// and returns its commands.
func (w seatBindingMembershipWorld) startAgent(t *testing.T, ctx context.Context, asked registryRequests) []startStep {
	t.Helper()
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	module, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/seat-start.mjs")
	if err != nil {
		t.Fatal(err)
	}
	instance := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(instance, "instance.json"), []byte(`{"resolutionRevision":"rev-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollment := filepath.Join(canonicalDir(t), "enrollment.json")
	if err := os.WriteFile(enrollment, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	handback := handbackRef(t, encodeMembershipHandback(w.handback))
	settings := map[string]string{
		"enrollment_identity_home": w.binding.Issuer.IdentityHome, "enrollment_id": w.binding.Issuer.ID,
		"enrollment_domain": w.binding.Issuer.Domain, "enrollment_registry_url": w.binding.Issuer.RegistryURL,
		"enrollment_person": w.binding.Person, "enrollment_result": enrollment, "enrollment_result_sha256": fileSHA256(t, enrollment),
		"client_path": client, "client_sha256": fileSHA256(t, client),
		"membership_handback": handback.Path, "membership_handback_sha256": handback.SHA256,
		"team_reader_home": w.binding.Team.ReaderHome, "team_admission_home": resolvedHome(t, w.op.home).Root,
	}
	origins := map[string]any{}
	for key := range settings {
		origins["/"+key] = map[string]string{"kind": "host"}
	}
	encoded := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	start := encoded(map[string]any{"module": "file://" + module, "receipts": asked.receipts, "env": map[string]string{
		"OATS_SETTINGS": encoded(settings), "OATS_SETTINGS_ORIGINS": encoded(origins), "OATS_DEFAULT_TEAM_ID": w.binding.Team.ID,
		"OATS_INSTANCE": "agent-1", "OATS_INSTANCE_HOME": instance, "OATS_SOUL_ID": "aweb/agent",
	}})
	node := exec.CommandContext(ctx, "node", "--input-type=module", "-e", startScript)
	node.Env = append(os.Environ(), "AWEB_TEST_START="+start, clientZoneEnv+"="+w.op.stack.zoneAddress())
	var stdout, stderr bytes.Buffer
	node.Stdout, node.Stderr = &stdout, &stderr
	if err := node.Run(); err != nil {
		t.Fatalf("run the start: %v\n%s", err, stderr.String())
	}
	var answer struct {
		Result struct {
			OK            bool
			Code, Message string
		}
		Steps []startStep
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil {
		t.Fatalf("the start's answer: %v\n%s", err, stdout.String())
	}
	all := asked.since(t, 0)
	for i, step := range answer.Steps {
		answer.Steps[i].Requests = all[step.From:step.To]
	}
	if !answer.Result.OK {
		t.Errorf("the start stopped: %s: %s", answer.Result.Code, answer.Result.Message)
	}
	return answer.Steps
}

// client runs the aweb client in its own process, as a member's command is
// run, and returns its JSON answer and what it asked.
func (w seatBindingMembershipWorld) client(t *testing.T, ctx context.Context, asked registryRequests, home string, args ...string) (map[string]any, []string) {
	t.Helper()
	before := len(asked.since(t, 0))
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, binary, append([]string{"--identity-home", home, "--json"}, args...)...)
	command.Env = append(os.Environ(), clientZoneEnv+"="+w.op.stack.zoneAddress())
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("%v: %v\n%s%s", args, err, stdout.String(), stderr.String())
	}
	var answer map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, stdout.String())
	}
	return answer, asked.since(t, before)
}

// counted is requests by route, most first.
func counted(requests []string) string {
	counts := map[string]int{}
	for _, request := range requests {
		counts[request]++
	}
	var lines []string
	for request, n := range counts {
		lines = append(lines, fmt.Sprintf("%3d %s", n, request))
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(b, a) })
	return strings.Join(lines, "\n")
}

// startRequests is the most each command of an agent's start may ask the
// registry. One read of the identities' status serves the whole start; the
// commands that create authority, approve, admit and connect, read it once
// more. Connect's are its own and the server's.
var startRequests = map[string]struct{ requests, status int }{
	"id team show-server":                     {2, 0},
	"id seat-binding preflight before_create": {2, 1},
	"id child approve":                        {1, 1},
	"id team add-member":                      {4, 1},
	"id team fetch-cert":                      {2, 0},
	"team connect":                            {6, 1},
}

// An agent's start asks the registry no more than its commands need.
func TestRegistryRequestsOfAnAgentStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	asked := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", asked.receipts)
	w := newSeatBindingMembershipWorld(t, ctx)
	asked.receiving(t)

	// What aweb spawn reads for a start's settings before it.
	for _, read := range []struct {
		name string
		run  func() error
	}{
		{"id team fetch-cert --export", func() error {
			_, _, err := w.export(t, ctx, w.person.personAtTerminal(true, nil).Person, w.op.stack.TXTResolver())
			return err
		}},
		{"who", func() error {
			_, err := executeWho(ctx, w.machine, "", w.op.stack.TXTResolver())
			return err
		}},
	} {
		before := len(asked.since(t, 0))
		if err := read.run(); err != nil {
			t.Fatalf("%s: %v", read.name, err)
		}
		requests := asked.since(t, before)
		t.Logf("%3d  %s\n%s", len(requests), read.name, counted(requests))
	}

	var total []string
	for _, step := range w.startAgent(t, ctx, asked) {
		t.Logf("%3d  %s\n%s", len(step.Requests), step.Step, counted(step.Requests))
		total = append(total, step.Requests...)
		status := 0
		for _, request := range step.Requests {
			if request == statusRead {
				status++
			}
		}
		if most := startRequests[step.Step]; len(step.Requests) > most.requests || status > most.status {
			t.Errorf("%s asked the registry %d times, %d for status; it may ask %d and %d", step.Step, len(step.Requests), status, most.requests, most.status)
		}
	}
	t.Logf("the start: %d\n%s", len(total), counted(total))
}

// Two connected members' messages ask the registry nothing once their
// evidence is fresh, as it is the second time.
func TestRegistryRequestsOfMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	asked := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", asked.receipts)
	for _, setting := range []string{"AWEB_MEMBER_STANDING", "AW_COMMAND_STANDING"} {
		t.Setenv(setting, "true")
	}
	w := newSeatBindingMembershipWorld(t, ctx)
	asked.receiving(t)
	ann, bob := w.binding.Team.ReaderHome, resolvedHome(t, w.op.teamWorld(t).memberNamed(t, ctx, "bob")).Root
	for _, home := range []string{ann, bob} {
		w.client(t, ctx, asked, home, "team", "connect", "--service", w.binding.Team.APIBase, "--team", w.binding.Team.ID)
	}
	step := func(round, home string, args ...string) map[string]any {
		answer, requests := w.client(t, ctx, asked, home, args...)
		name := strings.Join(args[:2], " ")
		t.Logf("%s %3d  %s\n%s", round, len(requests), name, counted(requests))
		if round == "second" && len(requests) > 0 {
			t.Errorf("%s asked the registry with fresh evidence:\n%s", name, counted(requests))
		}
		return answer
	}
	for _, round := range []string{"first", "second"} {
		step(round, ann, "mail", "send", "--to", "bob", "--subject", "hello "+round, "--body", "hello")
		inbox := step(round, bob, "mail", "inbox")
		messages, _ := inbox["messages"].([]any)
		if len(messages) == 0 {
			t.Fatalf("bob's inbox: %v", inbox)
		}
		step(round, bob, "mail", "reply", messages[0].(map[string]any)["message_id"].(string), "--body", "hello yourself")
		step(round, ann, "mail", "inbox")
		step(round, ann, "chat", "send-and-leave", "bob", "hello", "--start-conversation")
		step(round, bob, "chat", "pending")
	}
}

// Founding an organisation asks the registry what is already there, writes
// the rest, for each of its two teams, and reads the result once.
func TestRegistryRequestsOfAFounding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", filepath.Join(canonicalDir(t), "requests.jsonl"))
	founding := newFoundedWorld(t, ctx).founding
	t.Logf("the founding: %d\n%s", len(founding), counted(founding))
	status := 0
	for _, request := range founding {
		if request == statusRead {
			status++
		}
	}
	// Status is read to issue the founder's certificate, to see whether it is
	// registered, and for the result. The founder's address is asked for,
	// registered, read back before the founder is admitted, and read with the
	// result: four of the 25.
	if len(founding) == 0 || len(founding) > 25 || status > 3 {
		t.Errorf("the founding asked the registry %d times, %d for status; it may ask 25 and 3", len(founding), status)
	}
}

// Adding a machine, inviting a person and joining a team each ask the
// registry once for what they need.
func TestRegistryRequestsOfAMachineAndAJoin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	asked := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", asked.receipts)
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	measure := func(name string, most, mostStatus int, run func() error) {
		t.Helper()
		before := len(asked.since(t, 0))
		if err := run(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		requests := asked.since(t, before)
		t.Logf("%3d  %s\n%s", len(requests), name, counted(requests))
		status := 0
		for _, request := range requests {
			if request == statusRead {
				status++
			}
		}
		if len(requests) == 0 || len(requests) > most || status > mostStatus {
			t.Errorf("%s asked the registry %d times, %d for status; it may ask %d and %d:\n%s", name, len(requests), status, most, mostStatus, strings.Join(requests, "\n"))
		}
	}
	person := signInHostedFounder(t, ctx, w)
	// The machine's ID is registered and read back; the person reads their own
	// status and the machine's key to sign for it; the certificate is
	// registered and its status read back; the machine's encryption key is
	// published.
	measure("machine add", 7, 2, func() error {
		p := noKeychain(t, person.ID, person.Domain, &bytes.Buffer{})
		p.Terminal = func() error { return nil }
		p.Confirm = func(string) (bool, error) { return true, nil }
		_, err := executeMachineAdd(ctx, p, person.Registry, resolver)
		return err
	})
	measure("machine add again", 2, 1, func() error {
		_, err := executeMachineAdd(ctx, noKeychain(t, person.ID, person.Domain, &bytes.Buffer{}), person.Registry, resolver)
		return err
	})
	// The team, the person's key and status, their address for the
	// certificate, and the certificate.
	var invited teamInviteOutput
	measure("team invite", 5, 1, func() (err error) {
		invited, err = inviteToTeam(ctx, teamInviteRequest{Recipient: person.ID, HumanDomain: person.Domain, Team: awid.BuildTeamID(w.domain, "admin"), Name: "alice"}, resolver, founderTeamController(w.home, resolver))
		return err
	})
	// The certificate and its status.
	measure("team join", 2, 0, func() error {
		_, err := executeTeamJoin(ctx, noKeychain(t, person.ID, person.Domain, &bytes.Buffer{}), invited.Invitation, resolver)
		return err
	})
}

// A thread of mail from one teammate who has an address asks the registry
// for that address once, however many mails the thread holds: the fresh
// read that says who holds the sender's key is shared by the rows of one
// read, as the roster is (aweb-fable 89e06819).
func TestRegistryRequestsOfAThreadFromAnAddressedTeammate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	asked := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", asked.receipts)
	w := newFoundedWorld(t, ctx)
	founder, teamID, run := w.mailing(t, ctx)
	resolver := w.stack.TXTResolver()
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil {
		t.Fatalf("Bob joins: %v", err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), w.stack.ServerURL, teamID, resolver); err != nil {
		t.Fatalf("Bob connects: %v", err)
	}
	asBob := []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder := []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	sent := func(args ...string) map[string]any {
		t.Helper()
		out := run(append(args, asFounder...)...)
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 || answer["message_id"] == nil {
			t.Fatalf("%v: exit %d, %s %s", args[:2], out.exit, out.stdout, out.stderr)
		}
		return answer
	}
	const mails = 30
	first := sent("mail", "send", "--to", "bob", "--subject", "A long matter", "--body", "mail 1")
	thread := first["conversation_id"].(string)
	for i := 2; i <= mails; i++ {
		sent("mail", "send", "--conversation-id", thread, "--body", fmt.Sprintf("mail %d", i))
	}

	const addressRead = "GET /v1/namespaces/{}/addresses/{}"
	asked.receiving(t)
	before := len(asked.since(t, 0))
	out := run(append([]string{"mail", "show", "--conversation-id", thread}, asBob...)...)
	var read struct {
		Messages []struct {
			VerificationStatus string `json:"verification_status"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out.stdout, &read); err != nil || out.exit != 0 || len(read.Messages) != mails {
		t.Fatalf("Bob reads the thread: exit %d, %d mails, %v: %s %s", out.exit, len(read.Messages), err, out.stdout, out.stderr)
	}
	for i, message := range read.Messages {
		if message.VerificationStatus != "verified" {
			t.Fatalf("mail %d of the thread reads %q", i+1, message.VerificationStatus)
		}
	}
	requests := asked.since(t, before)
	t.Logf("a thread of %d mails asked the registry %d times:\n%s", mails, len(requests), counted(requests))
	reads := 0
	for _, request := range requests {
		if request == addressRead {
			reads++
		}
	}
	// The sender's address, once. Bob's own is his to know.
	if reads != 1 {
		t.Errorf("a thread of %d mails from one teammate read an address at the registry %d times; it reads the sender's once", mails, reads)
	}

	// Bob answers five times, and the founder reads the thread: Bob's
	// address is asked for once too, whatever the registry answers for it,
	// and the founder's own at most once.
	const answers = 5
	for i := 1; i <= answers; i++ {
		if out := run(append([]string{"mail", "send", "--conversation-id", thread, "--body", fmt.Sprintf("answer %d", i)}, asBob...)...); out.exit != 0 {
			t.Fatalf("Bob's answer %d: exit %d, %s %s", i, out.exit, out.stdout, out.stderr)
		}
	}
	before = len(asked.since(t, 0))
	out = run(append([]string{"mail", "show", "--conversation-id", thread}, asFounder...)...)
	if err := json.Unmarshal(out.stdout, &read); err != nil || out.exit != 0 || len(read.Messages) != mails+answers {
		t.Fatalf("the founder reads the thread: exit %d, %d mails, %v: %s %s", out.exit, len(read.Messages), err, out.stdout, out.stderr)
	}
	requests = asked.since(t, before)
	t.Logf("the founder's read of %d mails asked the registry %d times:\n%s", mails+answers, len(requests), counted(requests))
	reads = 0
	for _, request := range requests {
		if request == addressRead {
			reads++
		}
	}
	if reads == 0 || reads > 2 {
		t.Errorf("the founder's read of %d mails read an address at the registry %d times; it reads Bob's once and its own at most once", mails+answers, reads)
	}
}
