//go:build permanent_run_fixture && unix

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
)

func TestPermanentWakeReceiptBindsExactStore(t *testing.T) {
	home, store := canonicalDir(t), canonicalDir(t)
	grantHome := filepath.Join(home, ".aweb-permanent-grant")
	executable := filepath.Join(canonicalDir(t), "aweb")
	digest := strings.Repeat("a", 64)
	runID, grantID := "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"
	meta := map[string]any{
		"kind": "permanent-run", "v": 1,
		"binding": map[string]string{
			"organization": "test.invalid", "team_id": "crew:test.invalid", "name": "resident", "soul": "fixture",
			"owner_did_aw": "owner", "address": "test.invalid/resident", "did_aw": "resident",
			"definition_commit": "definition", "registry_url": "https://registry.test.invalid", "service_url": "https://service.test.invalid/api",
		},
		"run_id": runID, "runtime_home": home, "grant_home": grantHome, "grant_id": grantID,
		"wake_state_dir": store, "client": map[string]string{"path": executable, "sha256": digest},
	}
	capabilities := map[string]any{"aweb.messaging": meta}
	write := func(name string, record any) {
		t.Helper()
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".oats-rollback-incomplete.json", map[string]any{
		"instance": filepath.Base(home), "inProgress": map[string]any{"pid": 1, "processStart": "before", "startedAt": "now"},
		"cleanup": map[string]any{"capabilityMeta": capabilities},
	})
	write("instance.json", map[string]any{"instance": filepath.Base(home)})
	checked := func() permanentWakeReceipt {
		t.Helper()
		receipt, err := readPermanentWakeReceipt(home, false)
		if err != nil || receipt.StateDir != store {
			t.Fatalf("the kernel receipt did not select its store: %+v %v", receipt, err)
		}
		return receipt
	}
	receipt := checked()
	target, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := wake.CheckPermanentOutcomeTarget(target, store, home, runID, grantID, receipt.Binding.TeamID); err != nil {
		t.Fatalf("native receipt differs from the history schema: %v", err)
	}
	reg := wake.Registration{
		Home: home, PrimaryIdentityHome: grantHome, Delivery: wake.DeliverySession, RuntimeDelivery: wake.RuntimeDeliveryExternalSession,
		Permanent: &wake.PermanentReceiverKey{RunID: runID, GrantID: grantID},
		ReceiveIdentities: []wake.ReceiveIdentity{{
			IdentityHome: grantHome, TeamID: receipt.Binding.TeamID,
			DeliveryOwner: wake.ReceiveOwnerSessionHints, EventClasses: []string{wake.EventClassMail},
		}},
	}
	if err := checkPermanentWakePair(reg, receipt, executable, digest, store); err != nil {
		t.Fatal(err)
	}
	other := canonicalDir(t)
	if err := checkPermanentWakePair(reg, receipt, executable, digest, other); err == nil {
		t.Fatal("the genuine run authorized a different existing store")
	}
	write("instance.json", map[string]any{"capabilityMeta": capabilities})
	checked()
	meta["wake_state_dir"] = other
	write("instance.json", map[string]any{"capabilityMeta": capabilities})
	if _, err := readPermanentWakeReceipt(home, false); err == nil || !strings.Contains(err.Error(), "receipts disagree") {
		t.Fatalf("crossed kernel receipts did not refuse: %v", err)
	}
	delete(meta, "wake_state_dir")
	write("instance.json", map[string]any{"capabilityMeta": capabilities})
	if _, err := readPermanentWakeReceipt(home, false); err == nil {
		t.Fatal("a grant-bearing receipt with a missing store selector was accepted")
	}

	meta["wake_state_dir"] = store
	write("instance.json", map[string]any{"modules": []any{}})
	cleanup := map[string]any{
		"version": 1, "repo": home, "work": "directory", "launched": false, "capabilityMeta": capabilities,
		"capabilityRuntime": []map[string]string{{"id": "aweb.messaging"}},
		"outstanding":       map[string]any{"hooks": []string{"aweb.messaging"}, "git": []string{}},
	}
	marker := map[string]any{"instance": filepath.Base(home), "createdAt": "2026-12-12T12:00:00Z", "cleanup": cleanup}
	write(".oats-rollback-incomplete.json", marker)
	if final, err := readPermanentWakeReceipt(home, true); err != nil || final != receipt {
		t.Fatalf("retained messaging cleanup did not recover the exact original run: %+v %v", final, err)
	}
	if _, err := readPermanentWakeReceipt(home, false); err == nil {
		t.Fatal("the retained cleanup descriptor enabled new admission")
	}
	write("instance.json", map[string]any{"repo": home, "work": "directory"})
	for _, retiring := range []bool{false, true} {
		if _, err := readPermanentWakeReceipt(home, retiring); err == nil || (retiring && !strings.Contains(err.Error(), "complete instance record")) {
			t.Fatalf("a complete instance without its matching receipt was treated as a stub: %v", err)
		}
	}
	meta["wake_state_dir"] = other
	write("instance.json", map[string]any{"capabilityMeta": capabilities})
	if _, err := readPermanentWakeReceipt(home, true); err == nil || !strings.Contains(err.Error(), "receipts disagree") {
		t.Fatalf("retirement accepted a crossed live receipt: %v", err)
	}
	meta["wake_state_dir"] = store
	write("instance.json", map[string]any{"modules": []any{}})
	for _, debt := range []map[string]any{
		{"hooks": []string{}, "git": []string{}},
		{"Hooks": []string{"aweb.messaging"}, "git": []string{}},
		{"hooks": []string{"aweb.messaging"}, "git": []string{}, "orphanedWork": true},
		{"hooks": []string{"aweb.messaging"}, "git": []string{}, "directory": "true"},
	} {
		cleanup["outstanding"] = debt
		write(".oats-rollback-incomplete.json", marker)
		if _, err := readPermanentWakeReceipt(home, true); err == nil {
			t.Fatalf("an invalid outstanding cleanup was accepted: %+v", debt)
		}
	}
	cleanup["outstanding"] = map[string]any{"hooks": []string{"aweb.messaging"}, "git": []string{}, "directory": true}
	write(".oats-rollback-incomplete.json", marker)
	if _, err := readPermanentWakeReceipt(home, true); err != nil {
		t.Fatalf("the valid directory cleanup debt refused: %v", err)
	}
	cleanup["branch"] = nil
	write(".oats-rollback-incomplete.json", marker)
	if _, err := readPermanentWakeReceipt(home, true); err == nil {
		t.Fatal("a null branch was accepted as an absent branch")
	}
	delete(cleanup, "branch")
	delete(meta, "grant_id")
	write(".oats-rollback-incomplete.json", marker)
	if recovered, err := readPermanentWakeIntent(home, true, true); err != nil || recovered.RunID != runID || recovered.GrantID != "" {
		t.Fatalf("exact grantless cleanup receipt: %+v %v", recovered, err)
	}
	if _, err := readPermanentWakeReceipt(home, false); err == nil {
		t.Fatal("grantless retirement evidence was admitted for registration")
	}
	marker["inProgress"] = map[string]any{"pid": 1, "processStart": "before", "startedAt": "now"}
	write(".oats-rollback-incomplete.json", marker)
	if recovered, err := readPermanentWakeIntent(home, true, true); err != nil || recovered.RunID != runID || recovered.GrantID != "" {
		t.Fatalf("exact grantless in-progress receipt: %+v %v", recovered, err)
	}
}

func TestPermanentWakeStoreRequiresExistingPrivateSelection(t *testing.T) {
	root := canonicalDir(t)
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "missing")
	if _, err := privatePermanentWakeStore(missing); err == nil {
		t.Fatal("an absent permanent wake store was accepted")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("checking the missing store created it: %v", err)
	}
	if _, err := privatePermanentWakeStore(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := privatePermanentWakeStore(root); err == nil {
		t.Fatal("a group-accessible permanent wake store was accepted")
	}
}

func TestPermanentWakeStoreSurvivesOnlyExactBrokerRestart(t *testing.T) {
	root := canonicalDir(t)
	path := filepath.Join(root, "store")
	if err := wake.InitializePermanentHistory(path); err != nil {
		t.Fatal(err)
	}
	store, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner, err := os.OpenFile(filepath.Join(root, "unqualified-owner"), os.O_CREATE|os.O_RDONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	run := func(files []*os.File, want string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPermanentWakeStoreBootstrapChild$")
		cmd.Env = append(os.Environ(), "AWEB_TEST_PERMANENT_WAKE_STORE="+path)
		cmd.ExtraFiles = files
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), want) {
			t.Fatalf("broker process wanted %q, got %v\n%s", want, err, out)
		}
	}
	exact := []*os.File{owner, store}
	// Both fresh broker processes reach the independent owner check only
	// when the launcher supplies the exact retained store.
	run(exact, "owner descriptor must carry one protected regular file")
	run(exact, "owner descriptor must carry one protected regular file")
	history := filepath.Join(path, "permanent-receiver.d", "history.json")
	if err := os.Rename(history, filepath.Join(root, "preserved-history.json")); err != nil {
		t.Fatal(err)
	}
	run(exact, "the original permanent wake history is unavailable")
	if _, err := os.Stat(history); !os.IsNotExist(err) {
		t.Fatalf("broker startup recreated the lost history: %v", err)
	}
	if err := wake.InitializePermanentHistory(path); err == nil {
		t.Fatal("the fixture initializer reopened a store with missing history")
	}
	if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
		t.Fatal(err)
	}
	if err := standingwake.Initialize(path); err != nil {
		t.Fatal(err)
	}
	run(exact, "not the original retained directory")
	run([]*os.File{owner}, "original private store directory on FD 4")
}

func TestPermanentWakeStoreBootstrapChild(t *testing.T) {
	path := os.Getenv("AWEB_TEST_PERMANENT_WAKE_STORE")
	if path == "" {
		t.Skip("requires an explicit disposable subprocess store")
	}
	os.Exit(runCLI([]string{"wake", "run", "--permanent-fixture-owner", "--state-dir", path, "--json"}, os.Stdout, os.Stderr))
}
