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
)

// registryRequests is what the stack's registries were asked: every request
// they received, in order, as "METHOD route".
type registryRequests struct{ receipts string }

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
		if request.Service == "registry" || request.Service == "team_registry" {
			found = append(found, request.Method+" "+routeParts.ReplaceAllString(request.Path, "$1{}"))
		}
	}
	return found[min(n, len(found)):]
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
const lines = () => { try { return readFileSync(receipts, "utf8").split("\n").filter((l) => l && /"service": "(team_)?registry"/.test(l)).length; } catch { return 0; } };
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

// What one agent's start asks the registry, by command.
func TestRegistryRequestsOfAnAgentStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	asked := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", asked.receipts)
	w := newSeatBindingMembershipWorld(t, ctx)
	before := len(asked.since(t, 0))
	var total []string
	for _, step := range w.startAgent(t, ctx, asked) {
		t.Logf("%3d  %s\n%s", len(step.Requests), step.Step, counted(step.Requests))
		total = append(total, step.Requests...)
	}
	t.Logf("world %d, start %d:\n%s", before, len(total), counted(total))
}
