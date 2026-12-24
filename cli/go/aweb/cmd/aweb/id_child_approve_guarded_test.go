package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

const approveAttempt = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"

// receivedFromSeat is requestedBySeat with the machine's guarded receipt of
// the request.
func (w seatBindingMembershipWorld) receivedFromSeat(t *testing.T, bindingID string) (binding map[string]any, key, invitation, q, requestID string) {
	t.Helper()
	binding, key, invitation, q, requestID = w.requestedBySeat(t, bindingID)
	prior := requestPrior(t, requestID, q)
	file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "receive", receiveAttempt, map[string]any{"request_file": prior["request_file"]}, prior, false))
	if run := w.guardedReceive(t, w.op.stack.TXTResolver(), w.machine.Root, q, file); run.exit != 0 {
		t.Fatalf("receive: exit %d; %s", run.exit, run.stdout)
	}
	return binding, key, invitation, q, requestID
}

func (w seatBindingMembershipWorld) approveEffect(t *testing.T, binding map[string]any, key, attempt, requestID, q string, membership bool) string {
	t.Helper()
	return writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "approve", attempt, map[string]any{"request_id": requestID, "out": "-"}, requestPrior(t, requestID, q), membership))
}

func (w seatBindingMembershipWorld) guardedApprove(t *testing.T, resolver awid.TXTResolver, home, requestID, file string) commandRun {
	t.Helper()
	return runCommandLine(t, resolver, home, "id", "child", "approve", requestID, "--out", "-", "--expected-binding-file", file)
}

func issuanceEntries(t *testing.T, home string) []string {
	t.Helper()
	entries, err := os.ReadDir(awconfig.IdentityIssuanceDir(home))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// TestGuardedApprove is the machine's signature for this binding's seat,
// made once: the attempt is stamped on the invitation in the write that
// first keeps the response, and the same attempt answers those exact bytes
// again without signing.
func TestGuardedApprove(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	machine := w.machine.Root
	response := func(t *testing.T, run commandRun) []byte {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("exit %d; stdout %s; stderr %s", run.exit, run.stdout, run.stderr)
		}
		if !bytes.HasSuffix(run.stdout, []byte("\n")) || bytes.Count(run.stdout, []byte("\n")) != 1 {
			t.Fatalf("stdout %q is not one response and one LF", run.stdout)
		}
		return bytes.TrimSuffix(run.stdout, []byte("\n"))
	}

	t.Run("signs once and answers the same bytes again", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.receivedFromSeat(t, "b2c3d4e5-f607-4b8c-9daf-1f2a3b4c5d6e")
		file := w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)
		logBefore := issuanceEntries(t, machine)
		first := response(t, w.guardedApprove(t, resolver, machine, requestID, file))
		inv := w.machineInvitation(t, invitation)
		want := &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: approveAttempt, IntentSHA256: fileSHA256(t, file)}
		if inv.Request.State != awid.IDRequestIssued || inv.Request.Response != string(first) || inv.Effects == nil || !reflect.DeepEqual(inv.Effects.Approve, want) {
			t.Fatalf("kept invitation request %+v effects %+v", inv.Request, inv.Effects)
		}
		if _, err := awid.DecodeIDCertificateResponse(first); err != nil {
			t.Fatalf("the answer is not a response: %v", err)
		}
		logAfter := issuanceEntries(t, machine)
		if len(logAfter) != len(logBefore)+1 {
			t.Fatalf("issuance log %v after %v", logAfter, logBefore)
		}

		if again := response(t, w.guardedApprove(t, failingTXTResolver{}, machine, requestID, file)); !bytes.Equal(again, first) {
			t.Fatalf("replay %q, want %q", again, first)
		}
		// Lost after the invitation kept the response, before the issuance
		// log: the same attempt completes the log and answers the same bytes.
		for _, name := range logAfter {
			if !contains(logBefore, name) {
				if err := os.Remove(filepath.Join(awconfig.IdentityIssuanceDir(machine), name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if again := response(t, w.guardedApprove(t, resolver, machine, requestID, file)); !bytes.Equal(again, first) {
			t.Fatalf("replay after a lost log %q, want %q", again, first)
		}
		if !reflect.DeepEqual(issuanceEntries(t, machine), logAfter) {
			t.Fatal("the replay did not complete the issuance log")
		}
		// Historical once the seat has moved on: the seat imports it.
		seat := binding["seat_home"].(string)
		if _, err := executeIDParentImport(ctx, resolvedHome(t, seat), first, idParentImportInput{Domain: w.binding.Issuer.Domain, Registry: w.op.stack.RegistryURL, Resolver: resolver}); err != nil {
			t.Fatal(err)
		}
		if again := response(t, w.guardedApprove(t, resolver, machine, requestID, file)); !bytes.Equal(again, first) {
			t.Fatalf("replay after import %q, want %q", again, first)
		}

		other := w.approveEffect(t, binding, key, "c3d4e5f6-0718-4c9d-8eb0-2a3b4c5d6e7f", requestID, q, true)
		requireGuardRefusal(t, w.guardedApprove(t, resolver, machine, requestID, other), codeSeatBindingMismatch, 2)
		if inv := w.machineInvitation(t, invitation); inv.Request.Response != string(first) {
			t.Fatal("another attempt changed the response")
		}
	})

	t.Run("an attempt kept while this one was checked wins under the lock", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.receivedFromSeat(t, "c3d4e5f6-0718-4c9d-8eb0-2a3b4c5d6e80")
		file := w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)
		afterGuardedApproveChecks = func() {
			store := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(machine)}
			inv, err := store.Invitation(invitation)
			if err != nil {
				t.Fatal(err)
			}
			inv.Effects.Approve = &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: "d4e5f607-1829-4dae-9fc1-3b4c5d6e7f80", IntentSHA256: fileSHA256(t, file)}
			if err := store.PutInvitation(inv); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedApproveChecks = nil }()
		logBefore := issuanceEntries(t, machine)
		requireGuardRefusal(t, w.guardedApprove(t, resolver, machine, requestID, file), codeSeatBindingMismatch, 2)
		if inv := w.machineInvitation(t, invitation); inv.Request.State != awid.IDRequestPending || inv.Request.Response != "" {
			t.Fatalf("the refused attempt signed: %+v", inv.Request)
		}
		if !reflect.DeepEqual(issuanceEntries(t, machine), logBefore) {
			t.Fatal("the refused attempt issued a certificate")
		}
	})

	t.Run("status no longer live when it would sign: unavailable, nothing signed", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.receivedFromSeat(t, "4b5c6d7e-8f90-4415-a628-a21425364759")
		file := w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)
		logBefore := issuanceEntries(t, machine)
		afterGuardedApproveChecks = func() { seatEvidenceNow = func() time.Time { return time.Now().Add(seatEvidenceLive) } }
		defer func() { afterGuardedApproveChecks, seatEvidenceNow = nil, time.Now }()
		requireGuardRefusal(t, w.guardedApprove(t, resolver, machine, requestID, file), codeSeatBindingUnavailable, 1)
		if inv := w.machineInvitation(t, invitation); inv.Request.State != awid.IDRequestPending || !reflect.DeepEqual(issuanceEntries(t, machine), logBefore) {
			t.Fatal("an approval on old status signed")
		}
	})

	t.Run("a new approval reads the live status: with no DNS it signs nothing", func(t *testing.T) {
		binding, key, invitation, q, requestID := w.receivedFromSeat(t, "3a4b5c6d-7e8f-4304-b517-910214253647")
		logBefore := issuanceEntries(t, machine)
		requireGuardRefusal(t, w.guardedApprove(t, failingTXTResolver{}, machine, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)), codeSeatBindingUnavailable, 1)
		if inv := w.machineInvitation(t, invitation); inv.Request.State != awid.IDRequestPending || !reflect.DeepEqual(issuanceEntries(t, machine), logBefore) {
			t.Fatal("an approval without its checks signed")
		}
	})

	t.Run("refuses before signing", func(t *testing.T) {
		for name, c := range map[string]struct {
			prepare func(t *testing.T) (home, requestID, file, invitation string)
			code    string
		}{
			"from a copy of the bound machine's home": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.receivedFromSeat(t, "d4e5f607-1829-4dae-9fc1-3b4c5d6e7f91")
				return copiedHome(t, machine).Root, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, q, true), invitation
			}, codeSeatBindingMismatch},
			"the same request in other bytes": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.receivedFromSeat(t, "18293a4b-5c6d-41e2-93f5-7f8091021425")
				raw, err := os.ReadFile(q)
				if err != nil {
					t.Fatal(err)
				}
				var indented bytes.Buffer
				if err := json.Indent(&indented, raw, "", "  "); err != nil {
					t.Fatal(err)
				}
				other := filepath.Join(canonicalDir(t), "indented.json")
				if err := os.WriteFile(other, indented.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return machine, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, other, true), invitation
			}, codeSeatBindingMismatch},
			"no membership": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.receivedFromSeat(t, "e5f60718-293a-4ebf-a0d2-4c5d6e7f8092")
				return machine, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, q, false), invitation
			}, codeSeatBindingInput},
			"a request received without the guard": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.requestedBySeat(t, "f6071829-3a4b-4fc0-b1e3-5d6e7f809203")
				raw, err := os.ReadFile(q)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := executeIDChildReceive(ctx, issuerSelection{Home: resolvedHome(t, machine)}, raw, resolver); err != nil {
					t.Fatal(err)
				}
				return machine, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, q, true), invitation
			}, codeSeatBindingMismatch},
			"a request approved without the guard": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.receivedFromSeat(t, "07182930-4b5c-40d1-82f4-6e7f80910314")
				if _, err := executeIDChildApprove(ctx, issuerSelection{Home: resolvedHome(t, machine)}, requestID, resolver); err != nil {
					t.Fatal(err)
				}
				return machine, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, q, true), invitation
			}, codeSeatBindingMismatch},
			"a membership artifact that is not its digest": {func(t *testing.T) (string, string, string, string) {
				binding, key, invitation, q, requestID := w.receivedFromSeat(t, "293a4b5c-6d7e-42f3-a406-809102142536")
				effect := w.exchangeEffect(t, binding, key, "approve", approveAttempt, map[string]any{"request_id": requestID, "out": "-"}, requestPrior(t, requestID, q), true)
				effect["membership"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
				return machine, requestID, writeSeatBindingJSON(t, effect), invitation
			}, codeSeatBindingInput},
		} {
			t.Run(name, func(t *testing.T) {
				home, requestID, file, invitation := c.prepare(t)
				before := w.machineInvitation(t, invitation)
				logBefore := issuanceEntries(t, machine)
				requireGuardRefusal(t, w.guardedApprove(t, resolver, home, requestID, file), c.code, 2)
				if !reflect.DeepEqual(w.machineInvitation(t, invitation), before) || !reflect.DeepEqual(issuanceEntries(t, machine), logBefore) {
					t.Fatal("the refusal changed the invitation or issued a certificate")
				}
			})
		}
	})
}

func contains(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// TestGuardedApproveReadsItsStatusItselfWithAFreshEntryPresent: the machine's
// signature for a seat creates authority, so it reads the machine's status
// at the registry itself (docs/id-certificates.md §4). An ordinary read of
// the same status a moment before left a fresh entry, in this process and
// in the machine's home, and the machine was revoked since: the ordinary
// read is still served that entry, and the approval signs nothing.
func TestGuardedApproveReadsItsStatusItselfWithAFreshEntryPresent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	binding, key, _, q, requestID := w.receivedFromSeat(t, "c3d4e5f6-0718-4c9d-8eb0-2a3b4c5d6e7f")
	file := w.approveEffect(t, binding, key, approveAttempt, requestID, q, true)
	machine, err := readBoundMachine(w.binding.Issuer, w.binding.Person)
	if err != nil {
		t.Fatal(err)
	}
	ordinary := func() error {
		status, err := readSeatStatus(ctx, w.binding.Issuer, machine.self.chain, machine.subject(), resolver, seatStatusOrdinary)
		if err != nil {
			return err
		}
		_, err = machine.check(w.binding.Issuer, w.binding.Person, status)
		return err
	}
	if err := ordinary(); err != nil {
		t.Fatalf("the machine before it is revoked: %v", err)
	}
	w.revokeMachine(t, ctx)
	if err := ordinary(); err != nil {
		t.Fatalf("an ordinary read is no longer served the entry of a moment ago, so this test shows nothing: %v", err)
	}
	before := issuanceEntries(t, w.machine.Root)
	run := w.guardedApprove(t, resolver, w.machine.Root, requestID, file)
	if run.exit == 0 {
		t.Fatalf("a revoked machine signed for a seat on an entry read before its revocation: %s", run.stdout)
	}
	if after := issuanceEntries(t, w.machine.Root); !reflect.DeepEqual(after, before) {
		t.Fatalf("the refused approval issued: %v after %v", after, before)
	}
}
