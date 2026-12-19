//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type retirementTestSeat struct {
	home, did, certificate, workspace string
}

// spawnRetirementTestSeat runs the guarded native start operations against the
// real registry and service. The seat never receives a copy of the team key.
func spawnRetirementTestSeat(t *testing.T, w seatBindingMembershipWorld, founder, bindingID string) retirementTestSeat {
	t.Helper()
	w.binding.SeatHome = filepath.Join(canonicalDir(t), "seat")
	binding, key := w.handedOff(t, bindingID)
	intent := w.admitEffect(t, binding, key, admitAttempt)
	run := w.founderAdmit(t, founder, key, intent)
	answer := admitAnswer(t, run)
	path := filepath.Join(canonicalDir(t), "admit-result.json")
	if err := os.WriteFile(path, run.stdout, 0o600); err != nil {
		t.Fatal(err)
	}
	home := binding["seat_home"].(string)
	certificate := answer["admission"].(map[string]any)["certificate_id"].(string)
	fetch := withIntent(t, w.fetchEffect(t, binding, key, path, answer), intent)
	if fetched := w.guardedFetch(t, home, certificate, fetch); fetched.exit != 0 {
		t.Fatalf("fetch: %s %s", fetched.stdout, fetched.stderr)
	}
	base := w.binding.Team.APIBase
	connect := withIntent(t, w.connectEffect(t, binding, key, path, answer, base), intent)
	connected := w.guardedConnect(t, home, base, connect)
	var out connectOutput
	if err := json.Unmarshal(connected.stdout, &out); err != nil || connected.exit != 0 ||
		out.Status != "connected" || out.WorkspaceID == "" || out.Alias != "seat-agent" {
		t.Fatalf("connect: exit %d, %v: %s %s", connected.exit, err, connected.stdout, connected.stderr)
	}
	return retirementTestSeat{home: home, did: key, certificate: certificate, workspace: out.WorkspaceID}
}

func (s retirementTestSeat) retire(t *testing.T, w seatBindingMembershipWorld, authority ...string) (workspaceRetireOutput, int) {
	t.Helper()
	run := runCommandLine(t, w.op.stack.TXTResolver(), s.home, append([]string{
		"workspace", "delete", s.workspace, "--retire-member", "--expect-certificate", s.certificate,
	}, authority...)...)
	var out workspaceRetireOutput
	if err := json.Unmarshal(run.stdout, &out); err != nil {
		t.Fatalf("retire: exit %d, %v: %s %s", run.exit, err, run.stdout, run.stderr)
	}
	if out.Release.Target.WorkspaceID != s.workspace || out.Release.Target.CertificateID != s.certificate ||
		out.Release.Subject.DID != s.did || out.Release.TeamID != w.binding.Team.ID {
		t.Fatalf("retire: exit %d, release does not bind the exact target: %s %s", run.exit, run.stdout, run.stderr)
	}
	return out, run.exit
}

func TestWorkspaceRetireFounderReleasesTheNameForAFreshSeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w, founder := newFounderSeatWorld(t, ctx)
	first := spawnRetirementTestSeat(t, w, founder.home, "43843234-7ebd-4435-bfe2-c31ca2874bb1")
	resolver := w.op.stack.TXTResolver()
	team := w.binding.Team
	peer := w.person.seatUnderMachine(t, ctx, w.machine, w.binding.Issuer.ID)
	added, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: team.Name, Namespace: team.Namespace, DID: didKeyOfHome(t, peer), Name: "sender", Local: true, Registry: team.RegistryURL,
	}, resolver, founderTeamController(founder.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, peer, team.Namespace, team.Name, added.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, peer, team.APIBase, team.ID, resolver); err != nil {
		t.Fatal(err)
	}
	const body = "Keep this in the old conversation."
	sent := runCommandLine(t, resolver, peer.Root, "mail", "send", "--to", "seat-agent", "--subject", "Before retirement",
		"--body", body, "--team", team.ID).thread(t)
	show := func(home string) commandRun {
		return runCommandLine(t, resolver, home, "mail", "show", "--conversation-id", sent.ConversationID, "--team", team.ID)
	}
	if sent.ConversationID == "" || len(show(first.home).thread(t).Messages) == 0 {
		t.Fatal("the original member could not read its own conversation")
	}

	deletes := countDeletes(t)
	refused, exit := first.retire(t, w, "--founder-home", founder.home+".missing")
	if exit != 2 || refused.Release.Code != "controller_key_missing" || deletes.Load() != 0 {
		t.Fatalf("retirement without the named founder: exit %d, %+v; sent %d deletes", exit, refused, deletes.Load())
	}
	// Interrupt after the service cleanup. The durable receipt precedes any
	// controller operation and lets the same request resume without a delete.
	afterRetireCleanup = func() {
		if err := os.Rename(founder.home, founder.home+".away"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterRetireCleanup = nil })
	out, exit := first.retire(t, w, "--founder-home", founder.home)
	afterRetireCleanup = nil
	if exit != 1 || out.Release.Outcome != "unknown" || out.AliasReleased ||
		!out.IdentityDeleted || !strings.Contains(out.NextStep, "--founder-home") {
		t.Fatalf("interrupted controller operation: exit %d, %+v", exit, out)
	}
	var receipt retirementReceipt
	raw, err := os.ReadFile(out.ReceiptPath)
	if err != nil || json.Unmarshal(raw, &receipt) != nil || !receipt.Delete.IdentityDeleted || receipt.Revoked {
		t.Fatalf("expected a retained cleanup receipt before revocation: %+v, %v", receipt, err)
	}
	status, err := w.op.registry(t).GetTeamCertificateStatus(ctx, team.RegistryURL, team.Namespace, team.Name, first.certificate)
	if err != nil || status.Status != "active" {
		t.Fatalf("certificate before confirmed revocation: %+v, %v", status, err)
	}
	if err := os.Rename(founder.home+".away", founder.home); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		out, exit = first.retire(t, w, "--founder-home", founder.home)
		if exit != 0 || out.Release.Outcome != "confirmed" || !out.IdentityDeleted || !out.AliasReleased {
			t.Fatalf("confirmed retirement: exit %d, %+v", exit, out)
		}
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("sent %d workspace deletes; expected exactly one", got)
	}
	if _, err := standinghome.LoadTeamKey(first.home, team.Namespace, team.Name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retirement put the founder's authority in the seat: %v", err)
	}

	second := spawnRetirementTestSeat(t, w, founder.home, "c628301d-bff6-427b-93ff-56fbc85e2878")
	if second.did == first.did || second.certificate == first.certificate || second.workspace == first.workspace {
		t.Fatalf("the retired identity or workspace was reused: %+v and %+v", first, second)
	}
	// This fixture applies signed feed ranges once a second. Wait only for
	// that explicitly typed condition, and require a real access refusal.
	deadline := time.NewTimer(12 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		got := show(second.home)
		if got.exit != 2 || strings.Contains(string(got.stdout), body) {
			t.Fatalf("the replacement's exact conversation read: exit %d, %s %s", got.exit, got.stdout, got.stderr)
		}
		refused := got.refusal(t)
		status := refused["http_status"]
		// mail show formats the service's 404 as an exact conversation error.
		if refused["message"] == "Not found: "+sent.ConversationID {
			break
		}
		if status != float64(http.StatusServiceUnavailable) || refused["reason"] != "standing_unavailable" {
			t.Fatalf("expected conversation access refusal, got %v", refused)
		}
		select {
		case <-deadline.C:
			t.Fatalf("member standing never became available: %v", refused)
		case <-tick.C:
		}
	}
}

func TestWorkspaceRetireKeyHolderResumesAfterConfirmedCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newKeyHolderWorld(t, ctx)
	w.publish(t, ctx, w.publishedTeam())
	member := spawnRetirementTestSeat(t, w.seatBindingMembershipWorld, w.founded.home, "bcce7ce2-2757-4034-9490-ad40ca98ed80")
	deletes := countDeletes(t)
	previous := keyHolderLeaves
	keyHolderLeaves = 0
	t.Cleanup(func() { keyHolderLeaves = previous })

	pending, exit := member.retire(t, w.seatBindingMembershipWorld, "--key-holder")
	if exit != 1 || pending.Release.Outcome != "pending" || pending.AliasReleased ||
		!pending.IdentityDeleted || !strings.Contains(pending.NextStep, "--key-holder") {
		t.Fatalf("held revocation: exit %d, %+v", exit, pending)
	}
	holder := newTeamKeyHolder(w.op.stack.TXTResolver(), t.Errorf)
	holder.answerAll(ctx)
	done, exit := member.retire(t, w.seatBindingMembershipWorld, "--key-holder")
	if exit != 0 || done.Release.Outcome != "confirmed" || !done.AliasReleased || !done.IdentityDeleted {
		t.Fatalf("confirmed remote retirement: exit %d, %+v", exit, done)
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("sent %d workspace deletes; expected exactly one", got)
	}
}

func TestWorkspaceRetireNameRaceAdmitsExactlyOneLiveOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, first, workspace := retireSeat(t, ctx, world, "worker")
	out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspace, first.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if err != nil || !out.AliasReleased {
		t.Fatalf("retire: %+v, %v", out, err)
	}

	type candidate struct {
		key  ed25519.PrivateKey
		cert *awid.TeamCertificate
		err  error
	}
	candidates := make([]candidate, 2)
	for i := range candidates {
		key := newKey(t)
		cert, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
			Team: world.teamID, MemberDIDKey: didOf(key), Alias: "worker", IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			t.Fatal(err)
		}
		candidates[i] = candidate{key: key, cert: cert}
	}

	ready, start, result := make(chan struct{}, 2), make(chan struct{}), make(chan candidate, 2)
	for _, contender := range candidates {
		go func(c candidate) {
			ready <- struct{}{}
			<-start
			c.err = world.registry.RegisterCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, c.cert, world.teamKey)
			result <- c
		}(contender)
	}
	<-ready
	<-ready
	close(start)
	a, b := <-result, <-result
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil {
		t.Fatalf("both contenders were refused: %v and %v", a.err, b.err)
	}
	detail := awid.DescribeError(b.err)
	if detail.HTTPStatus != http.StatusConflict || detail.Reason != "alias_active" {
		t.Fatalf("the second owner was not refused with alias_active: %+v, %v", detail, b.err)
	}
	next := memberHome(t, world.stack.RegistryURL, world.teamID, "worker", a.key, a.cert)
	connected, err := executeWorkspaceConnect(ctx, resolvedHome(t, next), world.stack.ServerURL, world.teamID, world.stack.TXTResolver())
	if err != nil || connected.WorkspaceID == "" || connected.WorkspaceID == workspace {
		t.Fatalf("the winning fresh owner could not connect: %+v, %v", connected, err)
	}
}
