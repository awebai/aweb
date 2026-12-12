//go:build permanent_mail_custody && unix

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/wake"
)

func TestInstalledDeclaredWakeAdmissionClosed(t *testing.T) {
	testInstalledDeclaredConversation(t, func(t *testing.T, p permanentMailWorld, home, seat string, call func(*testing.T, ...string) awebRun) {
		state := filepath.Join(canonicalDir(t), "wake")
		bind := func(identityHome string) string {
			t.Helper()
			b, err := json.Marshal(wake.ReceiveIdentity{
				IdentityHome: identityHome, TeamID: p.w.teamID, DeliveryOwner: wake.ReceiveOwnerSessionHints,
				EventClasses: []string{wake.EventClassMail},
			})
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		register := func(home, identity string) awebRun {
			return call(t, "wake", "register", "--home", home, "--state-dir", state,
				"--runtime-delivery", wake.RuntimeDeliveryExternalSession, "--backend", "tmux",
				"--receive-identity-json", bind(identity), "--json")
		}

		// The newly launched worker is real. It has no owner descriptor and
		// trying to register its current grant must leave no broker state.
		result := register(home, seat)
		var refusal cliErrorEnvelope
		if result.exit != 2 || json.Unmarshal(result.stdout, &refusal) != nil ||
			refusal.Error.Code != codeIdentityHomeNotStanding {
			t.Fatalf("grant admission without the owner context: exit=%d code=%q", result.exit, refusal.Error.Code)
		}
		if _, err := os.Lstat(state); !os.IsNotExist(err) {
			t.Fatalf("refused grant registration changed its disposable state dir: %v", err)
		}
		t.Logf("physical wake register refused the active grant before creating state: %s", refusal.Error.Code)

		// Broker open and reopen both call this production opener at the
		// frozen pair. Verify the first stream boundary without starting a
		// daemon or inserting a registration that the CLI refuses.
		opener, err := wakeStreamOpener(p.ctx, seat, p.w.teamID)
		if opener != nil || err == nil || !strings.Contains(err.Error(), "is not a standing identity home") {
			t.Fatalf("active grant reached a receive stream: %v", err)
		}
		t.Log("broker stream opener refused the same grant seat before opening SSE")

		// A different local stand-alone identity can still register and
		// remove its own receiver using the same physical binary.
		local, _, _ := member(t, p.ctx, p.w, "wake-neighbor")
		localHome := canonicalDir(t)
		result = register(localHome, local.Root)
		if result.exit != 0 {
			t.Fatalf("unrelated local wake registration: exit=%d stdout=%s stderr=%s", result.exit, result.stdout, result.stderr)
		}
		store, err := wake.NewStore(state)
		if err != nil {
			t.Fatal(err)
		}
		accepted, found, err := store.LoadRegistration(localHome)
		if err != nil || !found || len(accepted.ReceiveIdentities) != 1 ||
			accepted.ReceiveIdentities[0].IdentityHome != local.Root || accepted.ReceiveIdentities[0].TeamID != p.w.teamID {
			t.Fatalf("local registration did not retain its exact identity and team: %v", err)
		}
		result = call(t, "wake", "deregister", "--home", localHome, "--state-dir", state, "--json")
		if result.exit != 0 {
			t.Fatalf("unrelated local wake deregistration: exit=%d stdout=%s stderr=%s", result.exit, result.stdout, result.stderr)
		}
		rows, faults, err := store.ListRegistrationsWithFaults()
		if err != nil || len(rows) != 0 || len(faults) != 0 {
			t.Fatalf("unexpected registration state after local deregistration: %v", err)
		}
		t.Log("the other local identity's registration and deregistration passed")
	})
}
