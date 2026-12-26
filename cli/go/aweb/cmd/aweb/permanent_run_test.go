//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/crashtest"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
	"golang.org/x/sys/unix"
)

func TestPermanentRunLifecycle(t *testing.T) {
	testPermanentRun(t, "lifecycle")
}

func TestPermanentRunWake(t *testing.T) {
	testPermanentRun(t, "wake")
}

func TestPermanentForegroundOwnerTiming(t *testing.T) {
	testPermanentRun(t, "foreground")
}

func TestPermanentForegroundCustodyOrdering(t *testing.T) {
	testPermanentRun(t, "custody")
}

func TestPermanentMachineCustodyDrain(t *testing.T) {
	testPermanentRun(t, "machine-drain")
}

// Each top-level test leases a fresh real registry rate limit allowance.
// One run at a time, whoever starts it, and never a new grant while an old
// one may stand (product spec section 13).
func TestAPermanentAgentHasOneRunAtATime(t *testing.T) {
	testPermanentRun(t, "agent")
}

func testPermanentRun(t *testing.T, mode string) {
	t.Setenv("HOME", canonicalDir(t))
	ctx := t.Context()
	var service leavingService
	var behind []*leavingService
	if mode == "agent" {
		behind = append(behind, &service)
	}
	w := newPermanentTestTeam(t, behind...)
	resolver := w.stack.TXTResolver()
	ownerHome, ownerKey, _ := registeredMember(t, ctx, w, "owner", "human")
	ownerSigned, err := standinghome.LoadSignedService(ownerHome, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	owner := idHolder{id: ownerSigned.Identity.StableID, didKey: didOf(ownerKey), key: ownerKey, chain: ownerSigned.Chain}
	issuer := seatBindingMembershipWorld{
		person:  personWorld{Resolver: resolver},
		binding: seatBinding{Issuer: seatBindingIssuer{RegistryURL: w.stack.RegistryURL, Domain: w.domain}},
	}
	agent := issuer.registeredUnder(t, ctx, owner)
	other := issuer.registeredUnder(t, ctx, owner)
	home := permanentTestResident(t, w, agent, "keeper")
	otherHome := permanentTestResident(t, w, other, "other")
	selection := permanentResidentSelection{Home: home, OwnerDID: owner.id, OwnerCertificate: ownerSigned.Certificate}
	lifecycle := permanentRunOwner{resolver: resolver, actorDID: owner.id, lookup: func(id, team string) (permanentResidentSelection, error) {
		if id == agent.id && team == w.teamID {
			return selection, nil
		}
		return permanentResidentSelection{}, fmt.Errorf("no protected selection for %s in %s", id, team)
	}}
	declaration := permanentRunDeclaration{Organization: w.domain, TeamID: w.teamID, Name: "keeper", Soul: "keeper", OwnerDID: owner.id}
	commit := strings.Repeat("1", 40)
	publish := func(replace bool, revision string, rows ...any) {
		t.Helper()
		if rows == nil {
			rows = []any{}
		}
		record := map[string]any{
			"v": 1, "domain": w.domain, "issuer": w.stack.RegistryURL, "definition_commit": revision,
			"every_agent_answers_to_a_person": true, "admin_team_id": w.teamID,
			"teams": []any{map[string]any{"team_id": w.teamID, "machine_ids": []any{}, "operations": []any{}, "permanent_agents": rows}},
		}
		signed, err := awid.SignOrganisationRecord(record, w.domain, w.stack.RegistryURL, w.namespaceKey)
		if err != nil {
			t.Fatal(err)
		}
		write := w.registry.CreateOrganisationRecordAt
		if replace {
			write = w.registry.ReplaceOrganisationRecordAt
		}
		if _, err := write(ctx, w.stack.RegistryURL, w.domain, signed, w.namespaceKey); err != nil {
			t.Fatal(err)
		}
	}
	row := map[string]any{"did_aw": agent.id, "owner_did_aw": owner.id}
	publish(false, commit, row)
	var prepared struct {
		Binding permanentRunBinding `json:"binding"`
	}
	if err := invokePermanentRun(ctx, lifecycle, "prepare", declaration, &prepared); err != nil {
		t.Fatal(err)
	}
	binding := prepared.Binding
	if binding.ResidentDID != agent.id || binding.DefinitionCommit != commit || binding.RegistryURL != w.stack.RegistryURL ||
		binding.Address != w.domain+"/keeper" || binding.ServiceURL != w.stack.ServerURL || binding.permanentRunDeclaration != declaration {
		t.Fatalf("prepare %+v", binding)
	}
	resident, _, err := signedTeamClient(ctx, home, w.teamID, nil)
	if err != nil {
		t.Fatal(err)
	}
	grants := func(t *testing.T) []aweb.IdentityGrantView {
		t.Helper()
		listed, err := resident.ListIdentityGrants(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return listed.Grants
	}
	makeRun := func(t *testing.T, n int) permanentRunMint {
		return permanentRunMint{
			permanentRunRequest: permanentRunRequest{
				Binding: binding, RunID: fmt.Sprintf("95f3eec0-9b4e-4874-ae72-%012d", n), RuntimeHome: canonicalDir(t),
			},
		}
	}
	mint := func(t *testing.T, run permanentRunMint) permanentRunResult {
		t.Helper()
		run.GrantHome = run.grantHome()
		result, err := lifecycle.mint(ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		if result.Status != "ready" || result.RunID != run.RunID || result.GrantHome != run.GrantHome ||
			!reflect.DeepEqual(result.Scopes, permanentWorkerScopes) {
			t.Fatalf("mint result %+v", result)
		}
		if _, err := standinghome.LoadGrantSeat(resolvedSeat(t, result.GrantHome), binding.TeamID); err != nil {
			t.Fatalf("load the actual minted seat through the worker loader: %v", err)
		}
		return result
	}
	release := func(run permanentRunMint, id string) (permanentRunResult, error) {
		return lifecycle.release(ctx, permanentRunRelease{permanentRunRequest: run.permanentRunRequest, GrantID: id})
	}
	assertRefuses := func(t *testing.T, err error, code string) {
		t.Helper()
		if got := refusalCode(err); got != code {
			t.Fatalf("want %s, got %q (%v)", code, got, err)
		}
	}

	if mode == "agent" {
		home := canonicalDir(t)
		next := 0
		start := func(at string, bound permanentRunBinding) (permanentRunMint, permanentRunResult, error) {
			next++
			run := permanentRunMint{permanentRunRequest: permanentRunRequest{
				Binding: bound, RunID: fmt.Sprintf("95f3eec0-9b4e-4874-ae72-%012d", 900+next), RuntimeHome: at,
			}}
			run.GrantHome = run.grantHome()
			var result permanentRunResult
			err := invokePermanentRun(ctx, lifecycle, "start", run, &result)
			return run, result, err
		}
		active := func() []string {
			t.Helper()
			var ids []string
			for _, view := range grants(t) {
				if view.RevokedAt == "" {
					ids = append(ids, view.GrantID)
				}
			}
			return ids
		}
		onlyActive := func(result permanentRunResult) {
			t.Helper()
			if got := active(); !slices.Equal(got, []string{result.GrantID}) {
				t.Fatalf("the grants that stand: %v, want only the last run's %s", got, result.GrantID)
			}
			if _, err := standinghome.LoadGrantSeat(resolvedSeat(t, result.GrantHome), binding.TeamID); err != nil {
				t.Fatalf("the working home's grant: %v", err)
			}
		}

		// A run that was killed left its grant: the next start ends it.
		first, firstResult, err := start(home, binding)
		if err != nil {
			t.Fatal(err)
		}
		onlyActive(firstResult)
		_, secondResult, err := start(home, binding)
		if err != nil || secondResult.GrantID == firstResult.GrantID {
			t.Fatalf("a start after a killed run: %+v, %v", secondResult, err)
		}
		onlyActive(secondResult)
		if recorded, err := lockPermanentRun(selection.Home, first.permanentRunRequest, false); err != nil || recorded.Phase != runRevoked || recorded.GrantID != firstResult.GrantID {
			t.Fatalf("the killed run's record: %+v, %v", recorded, err)
		} else {
			recorded.close()
		}

		// The organization was applied again between two starts: the new run
		// is under the new file, and says so.
		publish(true, strings.Repeat("2", 40), row)
		_, applied, err := start(home, binding)
		if err != nil || applied.Binding == nil || applied.Binding.DefinitionCommit != strings.Repeat("2", 40) {
			t.Fatalf("a start after an apply: %+v, %v", applied, err)
		}
		onlyActive(applied)
		again := struct{ Binding permanentRunBinding }{*applied.Binding}

		// Taken out of the file, it does not start, and its grant is left for
		// a stop or a retire to end.
		publish(true, strings.Repeat("3", 40))
		if _, _, err := start(home, again.Binding); refusalCode(err) != "permanent_declaration_mismatch" {
			t.Fatalf("a start of an agent that is not in the file: %v", err)
		}
		onlyActive(applied)
		publish(true, strings.Repeat("2", 40), row)

		// A second working home is another run beside this one.
		elsewhere := canonicalDir(t)
		if _, _, err := start(elsewhere, again.Binding); refusalCode(err) != "permanent_run_elsewhere" || !strings.Contains(err.Error(), home) {
			t.Fatalf("a run beside a run: %v", err)
		}
		onlyActive(applied)

		// Two starts at once: one runs, and the other says why it does not.
		lock, err := lockPermanentAgent(resolvedHome(t, selection.Home.Root), again.Binding.Address)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := start(home, again.Binding); refusalCode(err) != "permanent_agent_starting" {
			t.Fatalf("a start beside a start: %v", err)
		}
		lock()
		onlyActive(applied)

		// A start that died just before its request left, or as it left: the
		// next one takes a new key and is not held up, and what the lost
		// request still makes is ended by the start or the end that sees it.
		// A grant that somebody made by hand is no run's, and stays.
		requested := func(n int) permanentRunMint {
			run := permanentRunMint{permanentRunRequest: permanentRunRequest{Binding: again.Binding, RunID: fmt.Sprintf("95f3eec0-9b4e-4874-ae72-%012d", n), RuntimeHome: home}}
			run.GrantHome = run.grantHome()
			return run
		}
		phaseOf := func(run permanentRunMint) (string, string) {
			t.Helper()
			intent, err := lockPermanentRun(selection.Home, run.permanentRunRequest, false)
			if err != nil {
				t.Fatal(err)
			}
			defer intent.close()
			return intent.Phase, intent.SessionDID
		}
		if ended, err := endOwnRun(ctx, home); err != nil || ended.Status != "ended" {
			t.Fatalf("end the run: %+v, %v", ended, err)
		}
		died := requested(999)
		if err := clearPermanentSeat(died.GrantHome); err != nil {
			t.Fatal(err)
		}
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-before-mint", died)
		_, after, err := start(home, again.Binding)
		if err != nil {
			t.Fatalf("a start after one that died before its grant: %v", err)
		}
		onlyActive(after)
		phase, lostKey := phaseOf(died)
		if phase != runPending {
			t.Fatalf("the record of a request that may still arrive is %s", phase)
		}
		byHand, err := resident.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{GrantDIDKey: didOf(newKey(t)), Scopes: []string{"mail.read"}, NeverExpires: true, Label: "by hand"})
		if err != nil {
			t.Fatal(err)
		}
		late, err := resident.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{GrantDIDKey: lostKey, Scopes: permanentWorkerScopes, NeverExpires: true, Label: died.RunID})
		if err != nil {
			t.Fatalf("the lost request arrives: %v", err)
		}
		_, afterLate, err := start(home, again.Binding)
		if err != nil {
			t.Fatal(err)
		}
		if got := active(); slices.Contains(got, late.GrantID) || slices.Contains(got, after.GrantID) || !slices.Contains(got, byHand.GrantID) || !slices.Contains(got, afterLate.GrantID) || len(got) != 2 {
			t.Fatalf("the grants that stand: %v; the late one is %s, the one by hand %s", got, late.GrantID, byHand.GrantID)
		}
		if phase, _ := phaseOf(died); phase != runRevoked {
			t.Fatalf("the record of the ended late grant is %s", phase)
		}
		if outcome, _, err := requestGrantRevocation(ctx, resident, byHand.GrantID, binding.TeamID); outcome != revocationConfirmed {
			t.Fatal(err)
		}

		// A lost request that made nothing is given up after a day.
		if err := clearPermanentSeat(afterLate.GrantHome); err != nil {
			t.Fatal(err)
		}
		nothing := requested(998)
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-before-mint", nothing)
		record := filepath.Join(permanentRunsDir(selection.Home), nothing.RunID+".json")
		for _, age := range []time.Duration{requestOutlives - time.Hour, requestOutlives + time.Hour} {
			then := time.Now().Add(-age)
			if err := os.Chtimes(record, then, then); err != nil {
				t.Fatal(err)
			}
			_, result, err := start(home, again.Binding)
			if err != nil {
				t.Fatal(err)
			}
			onlyActive(result)
			want := runPending
			if age > requestOutlives {
				want = runAbsent
			}
			if phase, _ := phaseOf(nothing); phase != want {
				t.Fatalf("the record of a request lost %s ago is %s, not %s", age, phase, want)
			}
		}

		// The service does not answer: the run goes on under the grant that
		// the home holds, and says why. With none left, it does not start.
		_, held, err := start(home, again.Binding)
		if err != nil {
			t.Fatal(err)
		}
		service.away.Store(true)
		_, kept, err := start(home, again.Binding)
		if err != nil || kept.Status != "kept" || kept.GrantID != held.GrantID || kept.RunID != held.RunID || !strings.Contains(kept.Reason, "503") {
			t.Fatalf("a start while the service is away: %+v, %v", kept, err)
		}
		if err := clearPermanentSeat(held.GrantHome); err != nil {
			t.Fatal(err)
		}
		if _, _, err := start(home, again.Binding); refusalCode(err) != "permanent_service_unavailable" {
			t.Fatalf("a start with no grant and no service: %v", err)
		}
		service.away.Store(false)
		_, last, err := start(home, again.Binding)
		if err != nil {
			t.Fatal(err)
		}
		onlyActive(last)

		// A run ends its own grant with nobody signed in, and only then is its
		// key gone; the next start closes its record.
		ended, err := endOwnRun(ctx, home)
		if err != nil || ended != (permanentEndResult{Status: "ended", GrantID: last.GrantID}) || len(active()) != 0 {
			t.Fatalf("a run that ends itself: %+v, %v", ended, err)
		}
		if _, err := os.Lstat(awconfig.GrantHomeSigningKeyPath(last.GrantHome)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the key of an ended grant: %v", err)
		}
		if again, err := endOwnRun(ctx, home); err != nil || again.Status != "none" {
			t.Fatalf("nothing left to end: %+v, %v", again, err)
		}
		_, following, err := start(home, again.Binding)
		if err != nil {
			t.Fatal(err)
		}
		onlyActive(following)

		// The agent is retired with the receipt of an earlier start, whose
		// answer the framework may have lost: every run of the home ends.
		if ended, err := release(died, ""); err != nil || ended.Status != "revoked" || len(active()) != 0 {
			t.Fatalf("retire: %+v, %v", ended, err)
		}
		if _, err := os.Lstat(awconfig.GrantHomeSigningKeyPath(following.GrantHome)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the key in the retired home: %v", err)
		}
		return
	}

	if mode == "machine-drain" {
		dir := canonicalDir(t)
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		finish, err := beginMachineCustodyDrain(dir, true, drainOwnerFixture, authorizedDrain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readMachineCustodyAdmission(dir); err == nil {
			t.Fatal("admission crossed the persisted first-use drain")
		}
		if err := finish(true); err != nil {
			t.Fatal(err)
		}
		run := makeRun(t, 54)
		run.GrantHome = run.grantHome()
		intent, err := lockPermanentRun(home, run.permanentRunRequest, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := intent.sessionKey(); err != nil {
			_ = intent.close()
			t.Fatal(err)
		}
		_ = intent.close()
		index, err := readMachineCustodyAdmission(dir)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := standinghome.LoadSignedService(home, binding.TeamID)
		if err != nil {
			t.Fatal(err)
		}
		index.Runs[run.RunID] = machineCustodyDependency{
			ResidentHome: home.Root, Request: run.permanentRunRequest, Inode: 1,
			Endpoint: permanentRunCustody{
				Socket: filepath.Join(dir, "custody.sock"), ServiceID: "95f3eec0-9b4e-4874-ae72-000000000051",
				CertificateID: signed.Certificate.CertificateID,
			},
		}
		if err := writeMachineCustodyIndex(dir, index); err != nil {
			t.Fatal(err)
		}
		// The unit's dependency was durable, but the attaching process
		// exited before writing the resident intent's endpoint reference.
		if _, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain); err == nil {
			t.Fatal("a locator whose original run has no attachment yet allowed shutdown")
		}
		reopened, err := readMachineCustodyAdmission(dir)
		if err != nil || reopened.Runs[run.RunID].Endpoint != index.Runs[run.RunID].Endpoint {
			t.Fatalf("the blocked drain changed the original locator: %v", err)
		}
		// A drain whose process died mid-change is taken over by its owner,
		// but the takeover discharges nothing: the open run still refuses and
		// the earlier drain stays recorded, keeping admission closed.
		crashed := reopened
		var lease unix.Stat_t
		if err := unix.Stat(filepath.Join(dir, machineCustodyDrainLeaseFile), &lease); err != nil {
			t.Fatal(err)
		}
		crashed.Drain, crashed.DrainOwner = "95f3eec0-9b4e-4874-ae72-0000000000dd", drainOwnerFixture
		crashed.DrainLease = fmt.Sprintf("%d:%d", uint64(lease.Dev), uint64(lease.Ino))
		if err := writeMachineCustodyIndex(dir, crashed); err != nil {
			t.Fatal(err)
		}
		if _, err := beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain); err == nil ||
			!strings.Contains(err.Error(), "stays recorded") {
			t.Fatalf("a takeover crossed an open run: %v", err)
		}
		if after, err := readMachineCustodyIndex(dir); err != nil || after.Drain != crashed.Drain || after.DrainOwner != drainOwnerFixture || after.DrainLease != crashed.DrainLease {
			t.Fatalf("a takeover refused by an open run ended the earlier drain: %+v %v", after, err)
		}
		if _, err := readMachineCustodyAdmission(dir); err == nil {
			t.Fatal("admission crossed a crashed drain")
		}
		publish(true, strings.Repeat("2", 40))
		if closed, err := release(run, ""); err != nil || closed.Status != "absent" || len(grants(t)) != 0 {
			t.Fatalf("exact staged release offline after withdrawal: %+v %v", closed, err)
		}
		finish, err = beginMachineCustodyDrain(dir, false, drainOwnerFixture, authorizedDrain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readMachineCustodyAdmission(dir); err == nil {
			t.Fatal("a new attachment reached a draining custody unit")
		}
		if err := finish(true); err != nil {
			t.Fatal(err)
		}
		reopened, err = readMachineCustodyAdmission(dir)
		if err != nil || len(reopened.Runs) != 0 {
			t.Fatalf("successful drain did not discharge the exact closed dependency: %v", err)
		}
		if err := os.Rename(filepath.Join(dir, "machine-custody.json"), filepath.Join(dir, "retained-index.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := beginMachineCustodyDrain(dir, true, drainOwnerFixture, authorizedDrain); err == nil {
			t.Fatal("a missing previously used index permitted reinitialization")
		}
		return
	}

	if mode == "custody" {
		run := makeRun(t, 50)
		run.GrantHome = run.grantHome()
		socket := filepath.Join(canonicalDir(t), "custody.sock")
		serviceID := "95f3eec0-9b4e-4874-ae72-000000000051"
		interrupted := errors.New("custody owner lost its reply after admitting the dependency")
		foreground := lifecycle
		foreground.retainActor = func(_ string, transition func() error) error { return transition() }
		readIntent := func() permanentRunIntent {
			t.Helper()
			path := filepath.Join(home.Root, grantsDir, "permanent-runs", run.RunID+".json")
			raw, err := readSeatBindingPrivateFileBytes(path, seatBindingInputMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			var intent permanentRunIntent
			if err := decodePermanentRun(raw, &intent); err != nil {
				t.Fatal(err)
			}
			return intent
		}
		var issuerID string
		foreground.custody = func(_ context.Context, selected standinghome.Home, signed standinghome.SignedService, request permanentRunRequest, admit func(string, string) error) (string, string, error) {
			staged := readIntent()
			if selected != home || request != run.permanentRunRequest || staged.Phase != runStaged || staged.SessionDID == "" ||
				staged.IssuerCertificateID != "" || staged.Custody != nil {
				t.Fatalf("custody admission preceded original staged intention: %+v", staged)
			}
			issuerID = signed.Certificate.CertificateID
			if err := admit(socket, serviceID); err != nil {
				return "", "", err
			}
			return "", "", interrupted
		}
		if _, err := foreground.mint(ctx, run); !errors.Is(err, interrupted) {
			t.Fatalf("interruption after custody admission: %v", err)
		}
		staged := readIntent()
		if staged.Phase != runStaged || staged.GrantID != "" || staged.Custody == nil ||
			*staged.Custody != (permanentRunCustody{Socket: socket, ServiceID: serviceID, CertificateID: issuerID}) {
			t.Fatalf("lost attachment reply lost its exact dependency: %+v", staged)
		}
		if _, err := os.Lstat(awconfig.GrantHomeStatePath(run.GrantHome)); !os.IsNotExist(err) || len(grants(t)) != 0 {
			t.Fatalf("the staged attachment published a worker or minted a grant: %v", err)
		}
		// Model retained state from a different certificate. Retry must
		// refuse before reentering the owner, with the staged record kept.
		intent, err := lockPermanentRun(home, run.permanentRunRequest, false)
		if err != nil {
			t.Fatal(err)
		}
		intent.Custody.CertificateID = "95f3eec0-9b4e-4874-ae72-000000000052"
		saveErr := intent.save(runStaged, "")
		intent.close()
		if saveErr != nil {
			t.Fatal(saveErr)
		}
		foreground.custody = func(context.Context, standinghome.Home, standinghome.SignedService, permanentRunRequest, func(string, string) error) (string, string, error) {
			t.Fatal("the changed certificate reached custody admission")
			return "", "", nil
		}
		_, err = foreground.mint(ctx, run)
		assertRefuses(t, err, "permanent_mint_certificate_changed")
		publish(true, strings.Repeat("2", 40))
		if closed, err := release(run, ""); err != nil || closed.Status != "absent" ||
			closed.RunID != run.RunID || readIntent().Phase != runAbsent || len(grants(t)) != 0 {
			t.Fatalf("exact staged closure after withdrawal with no custody: %+v %v", closed, err)
		}
		return
	}

	if mode == "wake" {
		targetFor := func(n int) permanentRunWakeTarget {
			run := makeRun(t, n)
			return permanentRunWakeTarget{
				permanentRunRequest: run.permanentRunRequest, GrantHome: run.grantHome(),
				GrantID: mint(t, run).GrantID,
			}
		}
		first, neighbor := targetFor(11), targetFor(12)
		// Reconstruct the protected owner from its original selection. The
		// checker must read the run again without mint-time memory.
		reopened := permanentRunOwner{resolver: resolver, actorDID: owner.id, lookup: lifecycle.lookup}
		checkSeat := func(target permanentRunWakeTarget) standinghome.GrantSeat {
			t.Helper()
			seat, err := reopened.checkWakeTarget(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			if seat.Grant.GrantID != target.GrantID || seat.Service.Base != binding.ServiceURL ||
				seat.Service.Registry != binding.RegistryURL || seat.Grant.Subject.DIDAW != binding.ResidentDID {
				t.Fatal("the checked seat differs from its run")
			}
			return seat
		}
		firstSeat, neighborSeat := checkSeat(first), checkSeat(neighbor)
		if firstSeat.SessionKey.Equal(neighborSeat.SessionKey) {
			t.Fatal("independent runs share a worker key")
		}
		before := len(grants(t))
		_, err := (permanentRunOwner{}).checkWakeTarget(ctx, first)
		assertRefuses(t, err, "permanent_owner_unavailable")

		crossed := first
		crossed.GrantHome = neighbor.GrantHome
		_, err = reopened.checkWakeTarget(ctx, crossed)
		assertRefuses(t, err, "permanent_wake_target_mismatch")
		crossed = first
		crossed.GrantID = neighbor.GrantID
		_, err = reopened.checkWakeTarget(ctx, crossed)
		assertRefuses(t, err, "permanent_grant_mismatch")
		crossed = first
		crossed.RunID = neighbor.RunID
		_, err = reopened.checkWakeTarget(ctx, crossed)
		assertRefuses(t, err, "permanent_run_mismatch")
		crossed = first
		crossed.Binding.OwnerDID = other.id
		_, err = reopened.checkWakeTarget(ctx, crossed)
		assertRefuses(t, err, "permanent_owner_mismatch")
		crossed = first
		crossed.Binding.ServiceURL += "/other"
		_, err = reopened.checkWakeTarget(ctx, crossed)
		assertRefuses(t, err, "permanent_run_mismatch")

		// Replace only the disposable first worker's key. A genuine neighbor
		// key cannot authorize the recorded grant on its own.
		keyPath := awconfig.GrantHomeSigningKeyPath(first.GrantHome)
		if err := awid.SaveSigningKey(keyPath, neighborSeat.SessionKey); err != nil {
			t.Fatal(err)
		}
		_, err = reopened.checkWakeTarget(ctx, first)
		assertRefuses(t, err, "permanent_grant_mismatch")
		if err := awid.SaveSigningKey(keyPath, firstSeat.SessionKey); err != nil {
			t.Fatal(err)
		}

		// Lose the exact release reply after the service confirms revocation
		// and before the owner records that outcome locally.
		releaseFirst := permanentRunRelease{permanentRunRequest: first.permanentRunRequest, GrantID: first.GrantID}
		permanentRunCrashAt(t, w, selection, "release", "permanent-run-revoke-confirmed", releaseFirst)
		commit, err := resident.IdentityGrantStatus(ctx, first.GrantID)
		if err != nil || commit.RevokedAt == "" {
			t.Fatalf("the exact grant was not revoked before the lost reply: %+v (%v)", commit, err)
		}
		_, err = reopened.checkWakeTarget(ctx, first)
		assertRefuses(t, err, "permanent_grant_inactive")

		// Unmount the disposable worker seat. Outcome replay uses the
		// retained resident authority regardless of this path's contents.
		if err := os.Rename(first.GrantHome, filepath.Join(canonicalDir(t), "released-worker")); err != nil {
			t.Fatal(err)
		}
		ownerAfterRevoke := permanentRunOwner{resolver: resolver, actorDID: owner.id, lookup: lifecycle.lookup}
		if err := ownerAfterRevoke.checkWakeOutcomeReplay(first); err != nil {
			t.Fatalf("authorize replay after remote revocation: %v", err)
		}
		crossed = first
		crossed.GrantID = neighbor.GrantID
		assertRefuses(t, ownerAfterRevoke.checkWakeOutcomeReplay(crossed), "permanent_grant_mismatch")
		crossed = first
		crossed.RunID = neighbor.RunID
		assertRefuses(t, ownerAfterRevoke.checkWakeOutcomeReplay(crossed), "permanent_run_mismatch")
		crossed = first
		crossed.Binding.OwnerDID = other.id
		assertRefuses(t, ownerAfterRevoke.checkWakeOutcomeReplay(crossed), "permanent_owner_mismatch")
		crossed = first
		crossed.GrantHome = neighbor.GrantHome
		assertRefuses(t, ownerAfterRevoke.checkWakeOutcomeReplay(crossed), "permanent_wake_target_mismatch")
		assertRefuses(t, (permanentRunOwner{}).checkWakeOutcomeReplay(first), "permanent_owner_unavailable")
		for range 2 {
			released, err := ownerAfterRevoke.release(ctx, releaseFirst)
			if err != nil || released.Status != "revoked" || released.RunID != first.RunID || released.GrantID != first.GrantID {
				t.Fatalf("replay exact release: %+v (%v)", released, err)
			}
			if err := ownerAfterRevoke.checkWakeOutcomeReplay(first); err != nil {
				t.Fatalf("authorize replay of the locally closed run: %v", err)
			}
		}
		after, err := resident.IdentityGrantStatus(ctx, first.GrantID)
		if err != nil || after.RevokedAt != commit.RevokedAt {
			t.Fatalf("release replay changed the service revocation: %+v (%v)", after, err)
		}
		_, err = reopened.checkWakeTarget(ctx, first)
		assertRefuses(t, err, "permanent_wake_run_unavailable")
		checkSeat(neighbor)
		if got := len(grants(t)); got != before {
			t.Fatalf("wake checks changed the number of grants: %d to %d", before, got)
		}

		// Retain the old disposable seat and reuse its runtime directory.
		// The old grant stays active to model an unconfirmed broker stop.
		// Neither that grant nor the path may let an old receiver use the
		// successor's session.
		if err := os.Rename(neighbor.GrantHome, filepath.Join(canonicalDir(t), "previous-worker")); err != nil {
			t.Fatal(err)
		}
		next := makeRun(t, 13)
		next.RuntimeHome = neighbor.RuntimeHome
		successor := permanentRunWakeTarget{
			permanentRunRequest: next.permanentRunRequest, GrantHome: next.grantHome(),
			GrantID: mint(t, next).GrantID,
		}
		if successor.GrantHome != neighbor.GrantHome || successor.GrantID == neighbor.GrantID {
			t.Fatal("reuse did not create a distinct grant at the same fixed home")
		}
		_, err = reopened.checkWakeTarget(ctx, neighbor)
		assertRefuses(t, err, "permanent_grant_mismatch")
		if live, err := resident.IdentityGrantStatus(ctx, neighbor.GrantID); err != nil || live.EffectiveStatus != "active" {
			t.Fatalf("checking the reused home changed the previous grant: %+v (%v)", live, err)
		}
		checkSeat(successor)
		return
	}

	if mode == "foreground" {
		actor := personlocal.Selection{Version: 1, Kind: "founder", Home: ownerHome.Root, Domain: w.domain, Registry: binding.RegistryURL, ID: owner.id}
		if err := personlocal.Select(actor); err != nil {
			t.Fatal(err)
		}
		crossed := actor
		crossed.ID = other.id
		requestFor := func(t *testing.T, number int) (permanentRunMint, permanentCrashRequest) {
			t.Helper()
			run := makeRun(t, number)
			run.GrantHome = run.grantHome()
			return run, permanentRunCheckpointRequest(t, w, selection, "mint", run, &actor)
		}
		switchActor := func(t *testing.T) {
			t.Helper()
			if err := personlocal.Choose(crossed); err != nil {
				t.Fatal(err)
			}
		}
		restoreActor := func(t *testing.T) {
			t.Helper()
			if err := personlocal.Choose(actor); err != nil {
				t.Fatal(err)
			}
		}

		t.Run("a delayed dispatch refuses the switched person", func(t *testing.T) {
			t.Cleanup(func() { restoreActor(t) })
			run, request := requestFor(t, 101)
			before := len(grants(t))
			output, err := permanentRunAtCheckpoint(t, request, "permanent-run-before-mint", func() { switchActor(t) })
			after := len(grants(t))
			if err == nil || !strings.Contains(output, "selected_person_mismatch") || after != before ||
				strings.Contains(output, "export") ||
				!strings.Contains(output, "The selected person changed before the grant mint could be dispatched.") {
				t.Fatalf("after changing person, grant count %d to %d and result %s (%v)", before, after, output, err)
			}
			intent, err := lockPermanentRun(home, run.permanentRunRequest, false)
			if err != nil {
				t.Fatal(err)
			}
			phase := intent.Phase
			intent.close()
			if phase != runStaged {
				t.Fatalf("refused dispatch advanced the intent to %s", phase)
			}
			restoreActor(t)
			if result, err := release(run, ""); err != nil || result.Status != "absent" {
				t.Fatalf("release of the original unminted run: %+v (%v)", result, err)
			}
		})

		t.Run("a delayed publication retains the original grant for release", func(t *testing.T) {
			t.Cleanup(func() { restoreActor(t) })
			run, request := requestFor(t, 102)
			before := len(grants(t))
			output, err := permanentRunAtCheckpoint(t, request, "permanent-run-before-seat", func() { switchActor(t) })
			if err == nil || !strings.Contains(output, "selected_person_mismatch") ||
				strings.Contains(output, "export") ||
				!strings.Contains(output, "The selected person changed before the worker seat could be published.") {
				t.Fatalf("a changed person published the worker seat: %s (%v)", output, err)
			}
			for _, path := range []string{awconfig.GrantHomeStatePath(run.GrantHome), filepath.Join(run.GrantHome, standinghome.GrantRegistryFile)} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("the refused publication left %s: %v", filepath.Base(path), err)
				}
			}
			intent, err := lockPermanentRun(home, run.permanentRunRequest, false)
			if err != nil {
				t.Fatal(err)
			}
			phase, grantID := intent.Phase, intent.GrantID
			intent.close()
			if phase != runMinted || grantID == "" || len(grants(t)) != before+1 {
				t.Fatalf("the confirmed original grant was lost: %s %s", phase, grantID)
			}
			restoreActor(t)
			publish(true, strings.Repeat("3", 40))
			if result, err := release(run, grantID); err != nil || result.Status != "revoked" || result.GrantID != grantID {
				t.Fatalf("release of the retained grant after withdrawal: %+v (%v)", result, err)
			}
			publish(true, commit, row)
		})

		t.Run("an unchanged person holds the lock through the pin and seat", func(t *testing.T) {
			run, request := requestFor(t, 103)
			lockPath, err := awconfig.PathInUserState("selected-person", "selection.lock")
			if err != nil {
				t.Fatal(err)
			}
			output, err := permanentRunAtCheckpoint(t, request, "permanent-run-pin-written", func() {
				lock, err := awconfig.TryLockExistingExclusive(lockPath)
				if err == nil {
					lock.Close()
				}
				if !errors.Is(err, awconfig.ErrLockUnavailable) {
					t.Fatalf("seat publication did not hold the retained selection: %v", err)
				}
			})
			var result permanentRunResult
			if err != nil || json.NewDecoder(strings.NewReader(output)).Decode(&result) != nil ||
				result.Status != "ready" || result.RunID != run.RunID {
				t.Fatalf("the unchanged owner did not publish the exact seat: %s (%v)", output, err)
			}
			seat, err := standinghome.LoadGrantSeat(resolvedSeat(t, run.GrantHome), binding.TeamID)
			if err != nil || seat.Grant.GrantID != result.GrantID {
				t.Fatalf("the verified seat does not hold the exact grant: %v", err)
			}
			if released, err := release(run, result.GrantID); err != nil || released.Status != "revoked" {
				t.Fatalf("release of the valid neighboring run: %+v (%v)", released, err)
			}
		})
		return
	}

	t.Run("declared and selected authority cannot be swapped", func(t *testing.T) {
		wrongOwner := declaration
		wrongOwner.OwnerDID = other.id
		_, err := lifecycle.prepare(ctx, wrongOwner)
		assertRefuses(t, err, "permanent_declaration_mismatch")
		wrongAgent := declaration
		wrongAgent.Name = "other"
		_, err = lifecycle.prepare(ctx, wrongAgent)
		assertRefuses(t, err, "permanent_declaration_mismatch")
		wrongTeam := declaration
		wrongTeam.TeamID = awid.BuildTeamID(w.domain, "other")
		_, err = lifecycle.prepare(ctx, wrongTeam)
		assertRefuses(t, err, "permanent_declaration_mismatch")

		crossed := lifecycle
		crossed.actorDID = other.id
		_, err = crossed.prepare(ctx, declaration)
		assertRefuses(t, err, "permanent_owner_mismatch")
		crossed.actorDID = owner.id
		crossed.lookup = func(string, string) (permanentResidentSelection, error) {
			selected := selection
			selected.Home = otherHome
			return selected, nil
		}
		_, err = crossed.prepare(ctx, declaration)
		assertRefuses(t, err, "permanent_resident_mismatch")

		run := makeRun(t, 1)
		run.GrantHome = run.grantHome()
		publish(true, strings.Repeat("2", 40), row)
		_, err = lifecycle.mint(ctx, run)
		assertRefuses(t, err, "permanent_declaration_changed")
		publish(true, commit, row)
		if got := grants(t); len(got) != 0 {
			t.Fatalf("authority refusals minted %d grants", len(got))
		}
	})

	t.Run("concurrent attempts keep one grant per durable run", func(t *testing.T) {
		run := makeRun(t, 2)
		run.GrantHome = run.grantHome()
		var errs [2]error
		var ready [2]permanentRunResult
		start := make(chan struct{})
		var group sync.WaitGroup
		for index := range errs {
			group.Go(func() {
				<-start
				ready[index], errs[index] = lifecycle.mint(ctx, run)
			})
		}
		close(start)
		group.Wait()
		if errs[0] != nil && errs[1] != nil {
			t.Fatalf("no successful start: %v", errs)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, awconfig.ErrLockUnavailable) {
				t.Fatalf("unrelated concurrent refusal: %v", err)
			}
		}
		replayed := mint(t, run)
		for i, result := range ready {
			if errs[i] == nil && replayed.GrantID != result.GrantID {
				t.Fatalf("same run changed grant: %v vs %v", replayed, result)
			}
		}
		if all := grants(t); len(all) != 1 || all[0].GrantID != replayed.GrantID {
			t.Fatalf("concurrent mint left %d grants, want exactly one", len(all))
		}
		crossed := run
		crossed.RunID = makeRun(t, 3).RunID
		_, err := lifecycle.mint(ctx, crossed)
		assertRefuses(t, err, "permanent_grant_home_conflict")
		if _, err := release(crossed, replayed.GrantID); refusalCode(err) != "permanent_run_missing" {
			t.Fatalf("release by another run: %v", err)
		}
		if _, err := os.Stat(filepath.Join(run.grantHome(), "signing.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("resident key path exists in the worker: %v", err)
		}
	})

	t.Run("before dispatch, lost mint reply, and release after withdrawal", func(t *testing.T) {
		before := makeRun(t, 4)
		before.GrantHome = before.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-key-staged", before)
		reopened := permanentRunOwner{resolver: resolver, actorDID: owner.id, lookup: lifecycle.lookup}
		held, err := lockPermanentRun(home, before.permanentRunRequest, false)
		if err != nil {
			t.Fatal(err)
		}
		locked, err := reopened.reconcileWakeMint(ctx, before)
		if closeErr := held.close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if !errors.Is(err, awconfig.ErrLockUnavailable) || locked.Status != "pending" || locked.GrantID != "" {
			t.Fatalf("reconciliation crossed an in-progress mint: %+v (%v)", locked, err)
		}
		permanentRunCrashAt(t, w, selection, "test-reconcile-wake-mint", "permanent-run-staged-seal-confirmed", before)
		for range 2 {
			ownerAfterSeal := permanentRunOwner{resolver: resolver, actorDID: owner.id, lookup: lifecycle.lookup}
			sealed, err := ownerAfterSeal.reconcileWakeMint(ctx, before)
			if err != nil || sealed != (permanentWakeMintResolution{Status: "sealed_pre_dispatch", RunID: before.RunID}) {
				t.Fatalf("exact staged seal or replay: %+v (%v)", sealed, err)
			}
		}
		closed, err := lockPermanentRun(home, before.permanentRunRequest, false)
		if err != nil {
			t.Fatal(err)
		}
		closedPhase := closed.Phase
		closed.close()
		if closedPhase != runAbsent || len(grants(t)) != 1 {
			t.Fatalf("sealing the staged mint did not persist a no-effect result: %s", closedPhase)
		}
		_, err = lifecycle.mint(ctx, before)
		assertRefuses(t, err, "permanent_run_closed")
		t.Log("recovered the durable staged seal after process loss, without any broker admission evidence")

		ordinary := makeRun(t, 40)
		ordinary.GrantHome = ordinary.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-key-staged", ordinary)
		if result, err := release(ordinary, ""); err != nil || result.Status != "absent" || result.RunID != ordinary.RunID {
			t.Fatalf("ordinary native release before dispatch %+v: %v", result, err)
		}

		missing := makeRun(t, 404)
		missing.GrantHome = missing.grantHome()
		unrecorded, err := reopened.reconcileWakeMint(ctx, missing)
		assertRefuses(t, err, "permanent_run_missing")
		if unrecorded != (permanentWakeMintResolution{Status: "pending", RunID: missing.RunID}) {
			t.Fatalf("a missing journal was reported as resolved: %+v", unrecorded)
		}

		pending := makeRun(t, 5)
		pending.GrantHome = pending.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-before-mint", pending)
		unresolved, err := reopened.reconcileWakeMint(ctx, pending)
		assertRefuses(t, err, "permanent_run_pending")
		if unresolved != (permanentWakeMintResolution{Status: "pending", RunID: pending.RunID}) {
			t.Fatalf("a possible dispatch was reported as resolved: %+v", unresolved)
		}
		_, err = lifecycle.mint(ctx, pending)
		assertRefuses(t, err, "permanent_run_pending")
		// The home is not held by a request whose answer was lost. The record
		// is, for the agent's next start.
		if result, err := release(pending, ""); err != nil || result.Status != "absent" {
			t.Fatalf("release with a lost request %+v: %v", result, err)
		}
		if open, err := openRuns(home, agent.id); err != nil || !slices.ContainsFunc(open, func(run permanentRunIntent) bool { return run.RunID == pending.RunID }) {
			t.Fatalf("the record of a lost request was closed: %+v, %v", open, err)
		}
		if all := grants(t); len(all) != 1 {
			t.Fatalf("an inconclusive lookup created an extra grant: %d grants", len(all))
		}

		lost := makeRun(t, 6)
		lost.GrantHome = lost.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-mint-confirmed", lost)
		var committed aweb.IdentityGrantView
		for _, view := range grants(t) {
			if view.Label == lost.RunID {
				committed = view
			}
		}
		if committed.GrantID == "" {
			t.Fatal("the original mint was not committed")
		}
		for range 2 {
			ownerAfterMint := permanentRunOwner{resolver: resolver, actorDID: owner.id, lookup: lifecycle.lookup}
			confirmed, err := ownerAfterMint.reconcileWakeMint(ctx, lost)
			if err != nil || confirmed != (permanentWakeMintResolution{Status: "committed", RunID: lost.RunID, GrantID: committed.GrantID}) {
				t.Fatalf("reconcile the original committed grant: %+v (%v)", confirmed, err)
			}
		}
		crossed := lost
		crossed.Binding.Name = "other"
		refused, err := reopened.reconcileWakeMint(ctx, crossed)
		assertRefuses(t, err, "permanent_run_mismatch")
		if refused.Status != "pending" || refused.GrantID != "" {
			t.Fatalf("crossed run exposed a grant: %+v", refused)
		}
		retained, err := lockPermanentRun(home, lost.permanentRunRequest, false)
		if err != nil {
			t.Fatal(err)
		}
		phase, storedGrant := retained.Phase, retained.GrantID
		retained.close()
		if phase != runPending || storedGrant != "" || len(grants(t)) != 2 {
			t.Fatalf("inspection changed the run or its grant count: phase %s, grant %q", phase, storedGrant)
		}
		if _, err := os.Lstat(filepath.Join(lost.GrantHome, standinghome.GrantRegistryFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inspection published a registry pin into the worker seat: %v", err)
		}
		if _, err := os.Lstat(awconfig.GrantHomeStatePath(lost.GrantHome)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the crash occurred after the grant was made available: %v", err)
		}
		t.Log("recovered the exact remotely committed grant twice with the journal still pending and no published seat")
		recovered := mint(t, lost)
		if recovered.GrantID != committed.GrantID || mint(t, lost).GrantID != committed.GrantID {
			t.Fatal("mint recovery or replay replaced the original grant")
		}
		all := grants(t)
		if len(all) != 2 {
			t.Fatalf("mint recovery left %d grants, want the two exact runs", len(all))
		}
		var neighbor string
		for _, view := range all {
			if view.GrantID != recovered.GrantID {
				neighbor = view.GrantID
			}
		}
		unacknowledged := makeRun(t, 7)
		unacknowledged.GrantHome = unacknowledged.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-mint-confirmed", unacknowledged)
		var unacknowledgedID string
		for _, view := range grants(t) {
			if view.Label == unacknowledged.RunID {
				unacknowledgedID = view.GrantID
			}
		}
		if unacknowledgedID == "" {
			t.Fatal("the unacknowledged mint was not committed")
		}
		publish(true, strings.Repeat("3", 40))
		_, err = lifecycle.mint(ctx, lost)
		assertRefuses(t, err, "permanent_declaration_mismatch")
		_, err = release(lost, neighbor)
		assertRefuses(t, err, "permanent_grant_mismatch")
		if result, err := release(unacknowledged, ""); err != nil || result.Status != "revoked" || result.GrantID != unacknowledgedID {
			t.Fatalf("release recovered the wrong unacknowledged grant after withdrawal %+v: %v", result, err)
		}
		permanentRunCrashAt(t, w, selection, "release", "permanent-run-revoke-confirmed", permanentRunRelease{permanentRunRequest: lost.permanentRunRequest})
		if result, err := release(lost, ""); err != nil || result.Status != "revoked" || result.GrantID != committed.GrantID {
			t.Fatalf("release after withdrawal %+v: %v", result, err)
		}
		if result, err := release(lost, committed.GrantID); err != nil || result.Status != "revoked" || result.GrantID != committed.GrantID {
			t.Fatalf("release replay %+v: %v", result, err)
		}
		for _, view := range grants(t) {
			if (view.GrantID == recovered.GrantID || view.GrantID == unacknowledgedID) != (view.RevokedAt != "") {
				t.Fatalf("revocation crossed the run boundary: grant %s status %s", view.GrantID, view.Status)
			}
		}
	})
	t.Run("reopen from a committed intent before worker state", func(t *testing.T) {
		publish(true, commit, row)
		run := makeRun(t, 8)
		run.GrantHome = run.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-pin-written", run)
		exact, err := lockPermanentRun(home, run.permanentRunRequest, false)
		if err != nil {
			t.Fatal(err)
		}
		grantID := exact.GrantID
		exact.close()
		if pin, identityPin, err := standinghome.ReadGrantRegistry(run.GrantHome, binding.TeamID); err != nil || pin != binding.RegistryURL || identityPin == "" {
			t.Fatalf("the interrupted publication lost its checked pin: %s (%v)", pin, err)
		}
		if _, err := os.Stat(awconfig.GrantHomeStatePath(run.GrantHome)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("grant.yaml should not yet be published: %v", err)
		}
		target := permanentRunWakeTarget{permanentRunRequest: run.permanentRunRequest, GrantHome: run.GrantHome, GrantID: grantID}
		_, err = lifecycle.checkWakeTarget(ctx, target)
		assertRefuses(t, err, "permanent_wake_seat_unavailable")
		if got := mint(t, run); got.GrantID != grantID {
			t.Fatalf("reopen minted %s in place of %s", got.GrantID, grantID)
		}
		if result, err := release(run, grantID); err != nil || result.Status != "revoked" {
			t.Fatalf("release reopened run %+v: %v", result, err)
		}
	})

	t.Run("a run made with other scopes is ended", func(t *testing.T) {
		today := permanentWorkerScopes
		permanentWorkerScopes = []string{"mail.read", "mail.send", "events.read"}
		defer func() { permanentWorkerScopes = today }()
		run := makeRun(t, 11)
		before := mint(t, run)
		permanentWorkerScopes = today
		_, err := lifecycle.mint(ctx, permanentRunMint{permanentRunRequest: run.permanentRunRequest, GrantHome: run.grantHome()})
		assertRefuses(t, err, "permanent_run_pending")
		if result, err := release(run, before.GrantID); err != nil || result.Status != "revoked" || result.GrantID != before.GrantID {
			t.Fatalf("release a run of three scopes: %+v, %v", result, err)
		}
	})

	t.Run("crossed worker registry refuses replay and keeps the exact release", func(t *testing.T) {
		run := makeRun(t, 10)
		run.GrantHome = run.grantHome()
		permanentRunCrashAt(t, w, selection, "mint", "permanent-run-pin-written", run)
		path := filepath.Join(run.GrantHome, standinghome.GrantRegistryFile)
		conflicting := []byte(`{"registry_url":"https://other-registry.test","identity_registry_url":"https://other-registry.test"}`)
		if err := os.WriteFile(path, conflicting, 0o600); err != nil {
			t.Fatal(err)
		}
		before := len(grants(t))
		_, err := lifecycle.mint(ctx, run)
		assertRefuses(t, err, "permanent_grant_registry_mismatch")
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, conflicting) || len(grants(t)) != before {
			t.Fatalf("crossed pin was changed or replay minted again: %v", err)
		}
		if result, err := release(run, ""); err != nil || result.Status != "revoked" {
			t.Fatalf("release with a crossed worker pin %+v: %v", result, err)
		}
	})

	t.Run("revoked owner membership refuses mint", func(t *testing.T) {
		err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, ownerSigned.Certificate.CertificateID, w.teamKey)
		if err != nil {
			t.Fatal(err)
		}
		run := makeRun(t, 9)
		run.GrantHome = run.grantHome()
		before := len(grants(t))
		if _, err := lifecycle.mint(ctx, run); err == nil {
			t.Fatal("a revoked owner membership passed the mint check")
		}
		if got := len(grants(t)); got != before {
			t.Fatalf("owner revocation still minted a grant: %d to %d", before, got)
		}
	})
}

// leavingService is the real service behind an origin that can stop answering.
type leavingService struct {
	backend string
	away    atomic.Bool
}

func (s *leavingService) serve(t *testing.T) string {
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		if s.away.Load() {
			http.Error(w, "away", http.StatusServiceUnavailable)
			return
		}
		backend, err := url.Parse(s.backend)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		backend.Path = ""
		httputil.NewSingleHostReverseProxy(backend).ServeHTTP(w, r)
	})
	return strings.Replace(origin, "127.0.0.1", "localhost", 1)
}

func invokePermanentRun(ctx context.Context, owner permanentRunOwner, op string, request, result any) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	var output bytes.Buffer
	if err := owner.run(ctx, op, bytes.NewReader(raw), &output); err != nil {
		return err
	}
	return json.Unmarshal(output.Bytes(), result)
}

func permanentTestResident(t *testing.T, w *teamWorld, agent idHolder, name string) standinghome.Home {
	t.Helper()
	ctx := t.Context()
	pin, domain := w.stack.RegistryURL, w.domain
	address := domain + "/" + name
	if _, err := w.registry.RegisterAddressAt(ctx, pin, domain, name, agent.id, agent.didKey, w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	issuer := teamMembershipIssuer{TeamID: w.teamID, Key: w.teamKey, Registry: w.registry, RegistryURL: pin}
	cert, err := issuer.issue(ctx, awid.TeamCertificateFields{
		MemberDIDAW: agent.id, MemberDIDKey: agent.didKey, MemberAddress: address, Alias: name, IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	home := boundMemberWithoutStanding(t, w, name, agent.key, cert, w.stack.ServerURL)
	writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: agent.didKey, StableID: agent.id, Address: address, RegistryURL: pin})
	if err := awconfig.SaveInstalledIDChain(home.Root, agent.chain); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, home, w.stack.ServerURL, w.teamID, w.stack.TXTResolver()); err != nil {
		t.Fatal(err)
	}
	return home
}

func newPermanentTestTeam(t *testing.T, behind ...*leavingService) *teamWorld {
	t.Helper()
	ctx := t.Context()
	domain, namespaceKey, teamKey := freshDomain(t), newKey(t), newKey(t)
	path := filepath.Join(canonicalDir(t), "awid-record.txt")
	var env []string
	for _, service := range behind {
		env = append(env, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+service.serve(t))
	}
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "", append(env,
		"AW_COMMAND_DNS_RECORD_FILE="+path, "AW_COMMAND_STANDING=true",
		"AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api",
		"AW_COMMAND_SERVER_REGISTRY=team", "AW_COMMAND_TEAM_REGISTRY_DOMAIN="+freshDomain(t),
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER="+didOf(newKey(t)))...)
	for _, service := range behind {
		service.backend = stack.ServerListenerURL
	}
	stack.RegistryURL = stack.TeamRegistryURL
	trustStackRegistry(t, stack)
	published := publishedRecordStack{realStack: stack, domain: domain, file: path}
	published.publish(t, ctx, "awid=v1; controller="+didOf(namespaceKey)+"; registry="+stack.RegistryURL+";")
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	_, origin, err := awid.CanonicalTeamServerURL(stack.ServerURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceWithDeliveryOriginAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey, origin); err != nil {
		t.Fatal(err)
	}
	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, domain, "crew", "Crew", didOf(teamKey), namespaceKey); err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(domain, "crew")
	world := &teamWorld{stack: stack, registry: registry, domain: domain, team: "crew", teamID: teamID, teamKey: teamKey, namespaceKey: namespaceKey}
	registerTeamService(t, stack.ServerURL, teamID, teamKey)
	world.publishServer(t, ctx, stack.ServerURL)
	return world
}

type permanentCrashRequest struct {
	Zone, Operation string
	Selection       permanentResidentSelection
	Request         json.RawMessage
	Actor           *personlocal.Selection
}

func permanentRunCrashAt(t *testing.T, w *teamWorld, selection permanentResidentSelection, op, point string, req any) {
	t.Helper()
	request := permanentRunCheckpointRequest(t, w, selection, op, req, nil)
	if output, err := permanentRunAtCheckpoint(t, request, point, nil); err == nil {
		t.Fatalf("child unexpectedly survived crash at %s: %s", point, output)
	}
}

func permanentRunCheckpointRequest(t *testing.T, w *teamWorld, selection permanentResidentSelection, op string, req any, actor *personlocal.Selection) permanentCrashRequest {
	t.Helper()
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return permanentCrashRequest{Zone: w.stack.zoneAddress(), Operation: op, Selection: selection, Request: raw, Actor: actor}
}

func permanentRunAtCheckpoint(t *testing.T, request permanentCrashRequest, point string, paused func()) (string, error) {
	t.Helper()
	input, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	ready, notice, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	defer notice.Close()
	control, hold, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	defer hold.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPermanentRunCrashChild$")
	cmd.Env = append(os.Environ(),
		"AWEB_TEST_PERMANENT_RUN_CHILD=1",
		"AWEB_INTERNAL_ROTATION_CRASH_TEST_PROTOCOL=aweb-internal-rotation-crash-test-v1",
		"AWEB_INTERNAL_ROTATION_CRASH_TEST_POINT="+point,
		"AWEB_INTERNAL_ROTATION_CRASH_TEST_READY_FD=3",
		"AWEB_INTERNAL_ROTATION_CRASH_TEST_CONTROL_FD=4")
	cmd.ExtraFiles = []*os.File{notice, control}
	cmd.Stdin = bytes.NewReader(input)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	notice.Close()
	control.Close()
	reached, readErr := bufio.NewReader(ready).ReadString('\n')
	if readErr != nil || strings.TrimSpace(reached) != point {
		_ = cmd.Wait()
		t.Fatalf("child did not reach %s: notice %q, read %v, output %s", point, reached, readErr, output.String())
	}
	if paused == nil {
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	} else {
		paused()
		if err := hold.Close(); err != nil {
			t.Fatal(err)
		}
	}
	err = cmd.Wait()
	return output.String(), err
}

func TestPermanentRunCrashChild(t *testing.T) {
	if os.Getenv("AWEB_TEST_PERMANENT_RUN_CHILD") != "1" {
		t.Skip("subprocess for the permanent run crash test")
	}
	var request permanentCrashRequest
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
		t.Fatal(err)
	}
	actor := permanentRunOwner{
		resolver: &awid.NetTXTResolver{Resolver: zoneResolver(request.Zone)},
		actorDID: request.Selection.OwnerDID,
		lookup:   func(string, string) (permanentResidentSelection, error) { return request.Selection, nil },
	}
	if request.Actor != nil {
		actor.confirmActor = func() error {
			current, err := personlocal.Selected()
			if err != nil {
				return err
			}
			if current != *request.Actor {
				return refuse("selected_person_mismatch", "The selected person changed.")
			}
			return nil
		}
		actor.retainActor = func(action string, effect func() error) error {
			return retainSelectedActor(*request.Actor, action, effect)
		}
	}
	if request.Operation == "mint" {
		// One run's own step, inside the agent's start.
		var run permanentRunMint
		if err := decodePermanentRun(request.Request, &run); err != nil {
			t.Fatal(err)
		}
		result, err := actor.mint(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			t.Fatal(err)
		}
		return
	}
	if request.Operation == "test-reconcile-wake-mint" {
		var run permanentRunMint
		if err := decodePermanentRun(request.Request, &run); err != nil {
			t.Fatal(err)
		}
		result, err := actor.reconcileWakeMint(t.Context(), run)
		if err != nil || result != (permanentWakeMintResolution{Status: "sealed_pre_dispatch", RunID: run.RunID}) {
			t.Fatalf("seal the staged run before interruption: %+v (%v)", result, err)
		}
		// The native seal has committed. This process cannot supply a
		// broker fence or even deliver the native result to its caller.
		crashtest.Checkpoint("permanent-run-staged-seal-confirmed", request.Selection.Home.Root)
		t.Fatal("the fixture did not interrupt at the committed seal")
	}
	root := newRootCommand(os.Stdout, os.Stderr)
	id, _, err := root.Find([]string{"id"})
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range id.Commands() {
		if command.Name() == "permanent-run" {
			id.RemoveCommand(command)
		}
	}
	id.AddCommand(newPermanentRunCommand(func(context.Context, string) (permanentRunOwner, error) { return actor, nil }))
	root.SetIn(bytes.NewReader(request.Request))
	root.SetArgs([]string{"id", "permanent-run", request.Operation, "--request-json", "-", "--json"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
}
