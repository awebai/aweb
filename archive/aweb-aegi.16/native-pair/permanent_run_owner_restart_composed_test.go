//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const permanentReopenProcess = "AWEB_TEST_PERMANENT_FRESH_OWNER"

type permanentReopenRequest struct {
	Startup          disposableResidentStartup
	OwnerCertificate *awid.TeamCertificate
	Verb             string
	Payload          json.RawMessage
}

func TestPermanentReopenOwnerProcess(t *testing.T) {
	if os.Getenv(permanentReopenProcess) != "1" {
		t.Skip("dedicated disposable owner subprocess")
	}
	var call permanentReopenRequest
	if err := json.NewDecoder(os.Stdin).Decode(&call); err != nil {
		t.Fatal(err)
	}
	resolver := zoneResolver(call.Startup.Zone)
	net.DefaultResolver = resolver
	record, err := readDisposableResident(call.Startup.File)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openDisposableResident(t.Context(), call.Startup, record); err != nil {
		t.Fatal(err)
	}
	home, err := standinghome.Resolve("", &record.Home)
	if err != nil {
		t.Fatal(err)
	}
	owner := permanentRunOwner{
		resolver: &awid.NetTXTResolver{Resolver: resolver},
		actorDID: call.Startup.Owner,
		lookup: func(id, team string) (permanentResidentSelection, error) {
			if record.Subject != id || record.Team != team {
				return permanentResidentSelection{}, fmt.Errorf("the retained owner selected another exact resident")
			}
			return permanentResidentSelection{Home: home, OwnerDID: record.Owner, OwnerCertificate: call.OwnerCertificate}, nil
		},
	}
	if err := owner.run(t.Context(), call.Verb, bytes.NewReader(call.Payload), os.Stdout); err != nil {
		t.Fatal(err)
	}
}

func checkPermanentOwnerRestartComposition(
	t *testing.T, w *teamWorld, owner permanentResidentSelection, binding permanentRunBinding,
	target, neighboring, unused permanentRunMint, withdraw func(),
) {
	t.Helper()
	ctx := t.Context()
	private := filepath.Join(canonicalDir(t), "protected")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(owner.Home.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	start := disposableResidentStartup{
		File: filepath.Join(private, "owner-selection.json"), Zone: w.stack.zoneAddress(),
		Subject: binding.ResidentDID, Team: binding.TeamID, Owner: binding.OwnerDID,
		AdoptHome: owner.Home.Root,
	}
	if out, err := runDisposableOwner(t, ctx, start); err != nil {
		t.Fatalf("adopt the protected resident: %v (%s)", err, out)
	}
	start.AdoptHome = ""
	original, err := os.ReadFile(start.File)
	if err != nil {
		t.Fatal(err)
	}
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(selection disposableResidentStartup, verb string, payload any, result *permanentRunResult) (string, error) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		input, err := json.Marshal(permanentReopenRequest{
			Startup: selection, OwnerCertificate: owner.OwnerCertificate, Verb: verb, Payload: raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, client, "-test.run=^TestPermanentReopenOwnerProcess$")
		cmd.Env = append(os.Environ(), permanentReopenProcess+"=1")
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err == nil {
			if strings.Contains(string(out), start.File) || strings.Contains(string(out), owner.Home.Root) {
				t.Fatal("the run answer disclosed the protected startup context")
			}
			err = json.NewDecoder(bytes.NewReader(out)).Decode(result)
		}
		return string(out), err
	}
	mint := func(run permanentRunMint) permanentRunResult {
		t.Helper()
		run.GrantHome = run.grantHome()
		var result permanentRunResult
		if out, err := invoke(start, "mint", run, &result); err != nil || result.Status != "ready" || result.RunID != run.RunID {
			t.Fatalf("fresh owner mint: %v (%s)", err, out)
		}
		return result
	}
	originalGrant, neighbor := mint(target), mint(neighboring)
	if originalGrant.GrantID == neighbor.GrantID {
		t.Fatal("independent runs received the same grant")
	}
	withdraw()
	var released permanentRunResult
	request := permanentRunRelease{permanentRunRequest: target.permanentRunRequest, GrantID: originalGrant.GrantID}
	anotherPerson, _, _ := registeredMember(t, ctx, w, "unrelated-owner", "human")
	otherOwner, err := standinghome.LoadSignedService(anotherPerson, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	crossed := start
	crossed.Owner = otherOwner.Identity.StableID
	if out, err := invoke(crossed, "release", request, &released); err == nil || !strings.Contains(out, "different resident, team or owner") {
		t.Fatalf("crossed owner released the original run: %v (%s)", err, out)
	}
	wrongRun := request
	wrongRun.permanentRunRequest = unused.permanentRunRequest
	if out, err := invoke(start, "release", wrongRun, &released); err == nil || !strings.Contains(out, "no intent for this exact run") {
		t.Fatalf("a missing run released the original grant: %v (%s)", err, out)
	}
	unused.GrantHome = unused.grantHome()
	if out, err := invoke(start, "mint", unused, &released); err == nil || !strings.Contains(out, "does not declare") {
		t.Fatalf("a fresh owner started from the withdrawn declaration: %v (%s)", err, out)
	}
	resident, _, err := signedTeamClient(ctx, owner.Home, binding.TeamID, nil)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := resident.ListIdentityGrants(ctx)
	if err != nil || len(listed.Grants) != 2 || listed.Grants[0].RevokedAt != "" || listed.Grants[1].RevokedAt != "" {
		t.Fatalf("the refusal controls changed the two original grants: %v", err)
	}
	if out, err := invoke(start, "release", request, &released); err != nil || released.Status != "revoked" ||
		released.RunID != target.RunID || released.GrantID != originalGrant.GrantID {
		t.Fatalf("reopened owner did not release the original run: %v (%s)", err, out)
	}
	if kept, err := os.ReadFile(start.File); err != nil || !bytes.Equal(kept, original) {
		t.Fatalf("release changed the deliberate owner selection: %v", err)
	}
	for _, check := range []struct {
		result permanentRunResult
		active bool
	}{{originalGrant, false}, {neighbor, true}} {
		cmd := runAweb(t, ctx, client, canonicalDir(t), "http://127.0.0.1:9",
			[]string{clientZoneEnv + "=" + w.stack.zoneAddress()},
			"--identity-home", check.result.GrantHome, "--team", w.teamID, "mail", "inbox", "--show-all", "--json")
		if check.active && cmd.exit != 0 || !check.active && (cmd.exit != 2 || !bytes.Contains(cmd.stdout, []byte("grant revoked"))) {
			t.Fatalf("unexpected worker inbox after exact release: active=%v exit=%d (%s)", check.active, cmd.exit, cmd.stdout)
		}
	}
	t.Log("fresh owner reopen released the original grant after withdrawal; crossed/missing controls caused no effects, another grant could read, and a new mint refused")
}
