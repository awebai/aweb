package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// handedWorld is an act world whose machine is running a start: the act is
// seen and not answered, and handed over as a start hands it.
type handedWorld struct {
	*actWorld
	act    *awid.MachineAct
	signed signedMachineAct
	path   string
}

func newHandedWorld(t *testing.T, ctx context.Context, change func(*actWorld, *signedMachineAct)) handedWorld {
	t.Helper()
	w := newActWorld(t, ctx)
	signed := w.signed(w.ownerKey, w.start(nil))
	if change != nil {
		change(w, &signed)
	}
	act, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + signed.Act))
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := w.acts.see(act); err != nil || !fresh {
		t.Fatalf("see the act: %v %v", fresh, err)
	}
	path, err := w.acts.hand(act, signed)
	if err != nil {
		t.Fatal(err)
	}
	return handedWorld{actWorld: w, act: act, signed: signed, path: path}
}

func (w handedWorld) export(ctx context.Context, path, team string) (teamExportCertOutput, string, error) {
	out := filepath.Join(canonicalDir(w.t), "membership.json")
	exported, err := w.acts.exportHandedMembership(ctx, path, w.world.op.domain, team, out)
	return exported, out, err
}

// TestAStartHandsItsActToTheFrameworkAndTheClientChecksItAgain: a start runs
// spawn with the act in a file of the machine's own, which is gone when the
// run returns. The client that the framework then asks for the person makes
// every check again, and answers only for an act this machine is running
// now: so the file gives nothing to anyone who writes one.
func TestAStartHandsItsActToTheFrameworkAndTheClientChecksItAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	t.Run("a start hands the act over, and takes it back", func(t *testing.T) {
		w := newActWorld(t, ctx)
		act := w.start(nil)
		signed := w.signed(w.ownerKey, act)
		signed.Invitation = "an-invitation"
		w.did(w.asks(ctx, signed), awid.MachineActStarted,
			"spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+act["request_id"].(string)+" --owner-act HANDED --json")
		var handed handedMachineAct
		data, err := os.ReadFile(filepath.Join(w.answers, "handed.json"))
		if err != nil || json.Unmarshal(data, &handed) != nil {
			t.Fatalf("what the framework was handed: %v %s", err, data)
		}
		if handed.Act != signed.Act || handed.Signature != signed.Signature || handed.Membership != w.membership || handed.Invitation != "an-invitation" {
			t.Fatalf("handed %+v", handed)
		}
		if mode, _ := os.ReadFile(filepath.Join(w.answers, "handed.mode")); string(mode) != "-rw-------\n" {
			t.Fatalf("the handed file's mode was %q", mode)
		}
		if left, err := os.ReadDir(w.acts.handedDir()); err != nil || len(left) != 0 {
			t.Fatalf("after the run the machine still holds %v, %v", left, err)
		}
	})

	t.Run("the client answers for the act the machine is running", func(t *testing.T) {
		w := newHandedWorld(t, ctx, nil)
		exported, out, err := w.export(ctx, w.path, "crew")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		handback, err := parseMembershipHandback(raw)
		if err != nil || handback.Certificate != w.membership || handback.TeamID != w.team() {
			t.Fatalf("the membership it wrote: %+v, %v", handback, err)
		}
		if exported.Status != "exported" || exported.TeamID != w.team() || exported.CertificateID != w.world.handback.CertificateID || exported.ExportPath != out ||
			exported.Person == nil || exported.Person.ID != w.person.Person.StableID || exported.Person.Domain != w.world.op.domain ||
			exported.Person.RegistryURL != w.world.op.stack.RegistryURL || exported.Person.HostedTeam || exported.Person.FounderHome != "" {
			t.Fatalf("exported %+v %+v", exported, exported.Person)
		}
	})

	t.Run("with an invitation the team is one a service holds the key of", func(t *testing.T) {
		w := newHandedWorld(t, ctx, func(_ *actWorld, signed *signedMachineAct) { signed.Invitation = "an-invitation" })
		if exported, _, err := w.export(ctx, w.path, "crew"); err != nil || exported.Person == nil || !exported.Person.HostedTeam {
			t.Fatalf("exported %+v, %v", exported, err)
		}
	})

	refused := func(t *testing.T, w handedWorld, path, team, code string) {
		t.Helper()
		exported, out, err := w.export(ctx, path, team)
		if errorCode(err) != code {
			t.Fatalf("exported %+v with %v, want %s", exported, err, code)
		}
		requireNoFile(t, out)
	}
	for name, c := range map[string]struct {
		change func(*actWorld, *signedMachineAct)
		after  func(handedWorld) (path, team string)
		code   string
	}{
		"a file of the same bytes that is not the machine's own": {nil, func(w handedWorld) (string, string) {
			data, err := os.ReadFile(w.path)
			if err != nil {
				t.Fatal(err)
			}
			elsewhere := filepath.Join(canonicalDir(t), filepath.Base(w.path))
			writeFileMode(t, elsewhere, string(data), 0o600)
			return elsewhere, "crew"
		}, codeOwnerActNotHanded},
		"an act the machine has answered": {nil, func(w handedWorld) (string, string) {
			if _, _, err := w.acts.answer(ctx, w.signed); err != nil {
				t.Fatal(err)
			}
			return w.path, "crew"
		}, codeOwnerActNotRunning},
		"an act the machine never saw": {nil, func(w handedWorld) (string, string) {
			if err := os.Remove(w.acts.recordPath(w.act.RequestID)); err != nil {
				t.Fatal(err)
			}
			return w.path, "crew"
		}, codeOwnerActNotRunning},
		"a forged act": {func(w *actWorld, signed *signedMachineAct) {
			_, forger, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			*signed = w.signed(forger, w.start(nil))
		}, nil, awid.MachineActSignatureInvalid},
		"an act for another machine": {func(w *actWorld, signed *signedMachineAct) {
			*signed = w.signed(w.ownerKey, w.start(func(act map[string]any) { act["machine"] = w.person.Person.StableID }))
		}, nil, awid.MachineActNotThisMachine},
		"an act that has expired": {nil, func(w handedWorld) (string, string) {
			w.acts.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
			return w.path, "crew"
		}, awid.MachineActExpired},
		"another team than the act's": {nil, func(w handedWorld) (string, string) { return w.path, "sales" }, awid.MachineActTeamNotAllowed},
		"an owner the team has removed": {nil, func(w handedWorld) (string, string) {
			if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.world.op.home), teamRemoveMemberRequest{
				Team: "crew", Namespace: w.world.op.domain, CertificateID: w.world.handback.CertificateID, Registry: w.world.op.pin(t),
			}, w.world.op.stack.TXTResolver()); err != nil {
				t.Fatal(err)
			}
			return w.path, "crew"
		}, "certificate_revoked"},
		"no certificate": {func(_ *actWorld, signed *signedMachineAct) { signed.Membership = "" }, nil, machineActMembershipMissing},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHandedWorld(t, ctx, c.change)
			path, team := w.path, "crew"
			if c.after != nil {
				path, team = c.after(w)
			}
			refused(t, w, path, team, c.code)
		})
	}
}

// TestAStartsSeatTakesTheInvitationItsOwnersActCameWith: for a team whose
// key a service holds, the service gives an invitation with the act. The
// start's seat gets it, and the machine's word that it is that seat's, only
// from the act the machine is running, for that act's team, service and
// name. Nothing is minted and nobody is asked.
func TestAStartsSeatTakesTheInvitationItsOwnersActCameWith(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	token, service := hostedAcceptToken(t), "https://child.example/api"
	invited := func(_ *actWorld, signed *signedMachineAct) { signed.Invitation = token }
	_, seat, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	seatKey := awid.ComputeDIDKey(seat.Public().(ed25519.PublicKey))

	t.Run("the invitation is written for the seat to accept", func(t *testing.T) {
		w := newHandedWorld(t, ctx, invited)
		out := filepath.Join(canonicalDir(t), "invitation")
		got, err := w.acts.handedInvitation(ctx, w.path, w.team(), service, out)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != "invited" || got.TeamID != w.team() || got.AliasHint != "dev-1" || got.InvitationFile != out {
			t.Fatalf("answered %+v", got)
		}
		read, err := readHostedSeatInvitation(out)
		if err != nil || read.Encoded() != token {
			t.Fatalf("the seat's invitation file: %v", err)
		}
	})

	t.Run("the machine states the seat", func(t *testing.T) {
		w := newHandedWorld(t, ctx, invited)
		at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
		text, signature, err := w.acts.seatStatement(ctx, w.path, token, seatKey, "dev-1", func() time.Time { return at })
		if err != nil {
			t.Fatal(err)
		}
		var stated map[string]any
		sum := sha256.Sum256([]byte(token))
		if json.Unmarshal([]byte(text), &stated) != nil || stated["machine"] != w.machineID || stated["request_id"] != w.act.RequestID ||
			stated["token_sha256"] != hex.EncodeToString(sum[:]) || stated["subject_did_key"] != seatKey || stated["made_at"] != "2026-12-22T10:00:00Z" || len(stated) != 6 {
			t.Fatalf("stated %s", text)
		}
		public, err := awid.ExtractPublicKey(w.machineKeyDID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawStdEncoding.DecodeString(signature)
		if err != nil || !ed25519.Verify(public, []byte(awid.MachineActSeatPrefix+text), raw) {
			t.Fatalf("the statement is not signed by the machine's key: %v", err)
		}
	})

	for name, c := range map[string]struct {
		change func(*actWorld, *signedMachineAct)
		after  func(handedWorld)
		team   func(handedWorld) string
		base   string
		token  string
		alias  string
		code   string
	}{
		"an act with no invitation":         {change: nil, code: codeOwnerActNoInvitation},
		"another team than the act's":       {change: invited, team: func(handedWorld) string { return "sales:example.com" }, code: awid.MachineActTeamNotAllowed},
		"another service than the token's":  {change: invited, base: "https://other.example/api", code: codeOwnerActNoInvitation},
		"another invitation than the act's": {change: invited, token: token + "A", code: codeOwnerActNoInvitation},
		"another name than the act's":       {change: invited, alias: "dev-2", code: awid.MachineActNameTaken},
		"an act the machine has answered": {change: invited, after: func(w handedWorld) {
			if _, _, err := w.acts.answer(ctx, w.signed); err != nil {
				t.Fatal(err)
			}
		}, code: codeOwnerActNotRunning},
		"a forged act": {change: func(w *actWorld, signed *signedMachineAct) {
			_, forger, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			*signed = w.signed(forger, w.start(nil))
			signed.Invitation = token
		}, code: awid.MachineActSignatureInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHandedWorld(t, ctx, c.change)
			if c.after != nil {
				c.after(w)
			}
			team, base, given, alias := w.team(), service, token, "dev-1"
			if c.team != nil {
				team = c.team(w)
			}
			if c.base != "" {
				base = c.base
			}
			if c.token != "" {
				given = c.token
			}
			if c.alias != "" {
				alias = c.alias
			}
			out := filepath.Join(canonicalDir(t), "invitation")
			// The token and the name are the statement's to refuse; the team
			// and the service the invitation file's.
			if c.token == "" && c.alias == "" {
				if got, err := w.acts.handedInvitation(ctx, w.path, team, base, out); errorCode(err) != c.code {
					t.Fatalf("the invitation: %+v, %v, want %s", got, err, c.code)
				}
				requireNoFile(t, out)
			}
			if c.team == nil && c.base == "" {
				if text, _, err := w.acts.seatStatement(ctx, w.path, given, seatKey, alias, time.Now); errorCode(err) != c.code {
					t.Fatalf("the statement: %s, %v, want %s", text, err, c.code)
				}
			}
		})
	}
}

// TestASeatsAcceptLeavesWhyItWasNotAdmitted: the accept of a seat leaves,
// beside the act its start was handed, in the machine's own directory and
// nowhere else, only what the seat's record has settled. Not admitted: the
// code of why. A record that cannot say, after an accept that ended in a
// wait or an error: that it is unsettled, whatever code the last answer
// gave. Any other end leaves nothing, and removes what an earlier run left.
func TestASeatsAcceptLeavesWhyItWasNotAdmitted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newHandedWorld(t, ctx, nil)
	left := func() string {
		t.Helper()
		data, err := os.ReadFile(seatRefusalPath(w.path))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(data)
	}
	refused := func(code string) error { return notAdmitted(code, seatBindingMismatch("refused")) }
	w.acts.leaveSeatRefusal(w.path, hostedOutcomeNotAdmitted, nil, refused("name_taken"))
	if got := left(); got != "name_taken\n" {
		t.Fatalf("a refused seat left %q", got)
	}
	if code, ok := seatLeft(w.path); !ok || code != "name_taken" {
		t.Fatalf("the machine reads %q %v", code, ok)
	}
	if info, err := os.Stat(seatRefusalPath(w.path)); err != nil || info.Mode().Perm() != 0o600 || filepath.Dir(seatRefusalPath(w.path)) != w.acts.handedDir() {
		t.Fatalf("what it left: %v %v", info, err)
	}
	// A code the machine does not know is left as it is, for the machine to
	// answer as unexplained.
	w.acts.leaveSeatRefusal(w.path, hostedOutcomeNotAdmitted, nil, refused("some_new_code"))
	if got := left(); got != "some_new_code\n" {
		t.Fatalf("a code the machine does not know left %q", got)
	}
	// A seat whose request is at the service with no final answer: a wait,
	// a refusal of a later send, or any error, is unsettled, and no code of
	// the service's is passed on.
	for _, end := range []struct {
		out any
		err error
	}{{hostedAcceptPending{Reason: "unavailable"}, nil}, {hostedAcceptPending{Reason: "unsettled"}, nil}, {hostedAcceptPending{Reason: "transport_uncertain"}, nil},
		{nil, refused("invitation_expired")}, {nil, seatBindingUnavailable("the seat home is held")}} {
		w.acts.leaveSeatRefusal(w.path, hostedOutcomeUnknown, end.out, end.err)
		if got := left(); got != machineActSeatUnsettled+"\n" {
			t.Fatalf("an accept that ended %+v %v, its record unsettled, left %q", end.out, end.err, got)
		}
	}
	// Admitted; not admitted with no code, or with words where a code goes;
	// a record that cannot say after an accept that ended well: nothing is
	// left, and what an earlier run left is gone.
	for _, end := range []struct {
		settled string
		out     any
		err     error
	}{{hostedOutcomeAdmitted, guardedAdmitOutput{Status: admissionStatusAdmitted}, nil}, {hostedOutcomeAdmitted, nil, refused("name_taken")},
		{hostedOutcomeNotAdmitted, nil, seatBindingMismatch("another failure")}, {hostedOutcomeNotAdmitted, nil, refused("Not a code\nname_taken")},
		{hostedOutcomeNotAdmitted, hostedAcceptPending{Reason: "unavailable"}, nil}, {hostedOutcomeUnknown, guardedAdmitOutput{Status: admissionStatusAdmitted}, nil}} {
		w.acts.leaveSeatRefusal(w.path, hostedOutcomeNotAdmitted, nil, refused("name_taken"))
		w.acts.leaveSeatRefusal(w.path, end.settled, end.out, end.err)
		if got := left(); got != "" {
			t.Fatalf("an accept that ended %s %+v %v left %q", end.settled, end.out, end.err, got)
		}
	}
	// A copy of the act elsewhere is not the machine's file: nothing is
	// written beside it, or beside the machine's.
	elsewhere := filepath.Join(canonicalDir(t), filepath.Base(w.path))
	data, err := os.ReadFile(w.path)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, elsewhere, string(data), 0o600)
	w.acts.leaveSeatRefusal(elsewhere, hostedOutcomeNotAdmitted, nil, refused("name_taken"))
	if _, err := os.Stat(seatRefusalPath(elsewhere)); !os.IsNotExist(err) || left() != "" {
		t.Fatalf("a copy of the act had a refusal left: %v %q", err, left())
	}
}

// TestASeatsConnectLeavesThatItsNameIsHeld: the connect of a seat a machine's
// start made, refused by the team's server because the server holds the
// seat's name, leaves that code beside the act of that start, and of no
// other: a connect given another act of the machine's leaves what is beside
// that act as it is. No other end of a connect leaves anything, or touches
// what the seat's accept left.
func TestASeatsConnectLeavesThatItsNameIsHeld(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newHandedWorld(t, ctx, nil)
	left := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(seatRefusalPath(path))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(data)
	}
	start := w.act.RequestID
	held := connectNameHeld{errors.New("POST /v1/connect returned 409")}
	for what, err := range map[string]error{
		"that succeeded":                     nil,
		"the server refused otherwise":       errors.New(`POST /v1/connect returned 409: {"detail":{"code":"alias_mismatch","message":"alias_active"}}`),
		"the server did not answer":          errors.New(`POST /v1/connect returned 503: {"detail":"down"}`),
		"the client refused before any call": seatBindingMismatch("refused"),
	} {
		w.acts.leaveConnectRefusal(w.path, start, err)
		if got := left(w.path); got != "" {
			t.Fatalf("a connect %s left %q", what, got)
		}
	}
	// Another act this machine handed to a start, with what its seat's
	// accept left beside it.
	next := w.actWorld.signed(w.ownerKey, w.start(func(act map[string]any) { act["name"] = "dev-2" }))
	other, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + next.Act))
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := w.acts.see(other); err != nil || !fresh {
		t.Fatalf("see the other act: %v %v", fresh, err)
	}
	otherPath, err := w.acts.hand(other, next)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, seatRefusalPath(otherPath), "name_taken\n", 0o600)
	// The seat's connect given that other act: the seat is of the first
	// act's start, by its own record. Nothing is left beside either.
	w.acts.leaveConnectRefusal(otherPath, start, held)
	if a, b := left(w.path), left(otherPath); a != "" || b != "name_taken\n" {
		t.Fatalf("a connect given another start's act left %q beside its own and %q beside the other", a, b)
	}
	// A seat whose record names no act's start, or another's.
	for _, of := range []string{"", other.RequestID} {
		w.acts.leaveConnectRefusal(w.path, of, held)
		if got := left(w.path); got != "" {
			t.Fatalf("a connect of a seat of the start %q, given this act, left %q", of, got)
		}
	}
	w.acts.leaveConnectRefusal(w.path, start, fmt.Errorf("seat connect: %w", held))
	if got := left(w.path); got != machineActNameHeld+"\n" {
		t.Fatalf("a connect refused because the name is held left %q", got)
	}
	if code, ok := seatLeft(w.path); !ok || code != machineActNameHeld {
		t.Fatalf("the machine reads %q %v", code, ok)
	}
	if got := left(otherPath); got != "name_taken\n" {
		t.Fatalf("the other act's code is now %q", got)
	}
	// A later connect that ends otherwise leaves that as it is.
	w.acts.leaveConnectRefusal(w.path, start, nil)
	if got := left(w.path); got != machineActNameHeld+"\n" {
		t.Fatalf("a later connect removed what was left: %q", got)
	}
	// Only beside an act the machine handed: a file elsewhere of the same
	// name is not written beside.
	elsewhere := filepath.Join(canonicalDir(t), start+".json")
	writeFileMode(t, elsewhere, "{}", 0o600)
	w.acts.leaveConnectRefusal(elsewhere, start, held)
	if _, err := os.Lstat(seatRefusalPath(elsewhere)); !os.IsNotExist(err) {
		t.Fatalf("a code was left beside a file that is not the machine's handed act (%v)", err)
	}
}
