package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/crashtest"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A permanent agent has one run at a time (product spec section 13). Its runs
// are recorded in its own identity home, so that home's lock decides between
// two starts, whoever makes them: a person, a schedule or a trigger.

const permanentAgentLock = "agent.lock"

// start gives the working home req names a new grant, under the declaration as
// it is applied now. It first ends what the agent's earlier runs left. A
// request of an earlier start whose answer was lost blocks nothing: its record
// stays open, and later starts look for its grant. When the service does not
// answer, the run goes on under the grant that the home still holds.
//
// The framework calls it in a start of that home, which it refuses while a
// session of the home runs, or in a restart, whose session is about to end.
func (o permanentRunOwner) start(ctx context.Context, req permanentRunMint) (permanentRunResult, error) {
	if err := req.validate(); err != nil {
		return permanentRunResult{}, err
	}
	applied, err := o.prepare(ctx, req.Binding.permanentRunDeclaration)
	if err != nil {
		return permanentRunResult{}, err
	}
	if applied.ResidentDID != req.Binding.ResidentDID {
		return permanentRunResult{}, refuse("permanent_declaration_changed", "%s is another agent now, %s. This home is the one of %s: end it with aweb retire.", applied.Address, applied.ResidentDID, req.Binding.ResidentDID)
	}
	req.Binding = applied
	selection, err := o.selected(applied)
	if err != nil {
		return permanentRunResult{}, err
	}
	unlock, err := lockPermanentAgent(selection.Home, applied.Address)
	if err != nil {
		return permanentRunResult{}, err
	}
	defer unlock()
	result, err := o.nextGrant(ctx, selection, req)
	if err != nil {
		return permanentRunResult{}, err
	}
	result.Binding = &applied
	return result, nil
}

func (o permanentRunOwner) nextGrant(ctx context.Context, selection permanentResidentSelection, req permanentRunMint) (permanentRunResult, error) {
	open, err := openRuns(selection.Home, req.Binding.ResidentDID)
	if err != nil {
		return permanentRunResult{}, err
	}
	for _, run := range open {
		if run.RuntimeHome == req.RuntimeHome {
			continue
		}
		if _, err := os.Lstat(run.RuntimeHome); err == nil {
			return permanentRunResult{}, refuse("permanent_run_elsewhere", "%s has another working home, %s, and one run at a time. End it first: aweb retire %s.",
				req.Binding.Address, run.RuntimeHome, filepath.Base(run.RuntimeHome))
		} else if !errors.Is(err, os.ErrNotExist) {
			return permanentRunResult{}, err
		}
	}
	var away *serviceAwayError
	if err := o.endRuns(ctx, selection, req.Binding, open); errors.As(err, &away) {
		// Read anew: the service may have ended that grant before it went away.
		still, err := openRuns(selection.Home, req.Binding.ResidentDID)
		if err != nil {
			return permanentRunResult{}, err
		}
		if kept := heldGrant(req, still); kept != nil {
			kept.Reason = away.Error()
			return *kept, nil
		}
		return permanentRunResult{}, refuse("permanent_service_unavailable", "%s was not started: its last grant has ended, and the service does not answer for a new one (%v).", req.Binding.Address, away)
	} else if err != nil {
		return permanentRunResult{}, fmt.Errorf("%w (%w)", refuse("permanent_run_not_ended", "The last run of %s may still have its grant, so no new one was started.", req.Binding.Address), err)
	}
	if err := clearPermanentSeat(req.grantHome()); err != nil {
		return permanentRunResult{}, err
	}
	return o.mint(ctx, req)
}

func permanentRunsDir(home standinghome.Home) string {
	return filepath.Join(home.Root, grantsDir, "permanent-runs")
}

func lockPermanentAgent(home standinghome.Home, address string) (func(), error) {
	dir := permanentRunsDir(home)
	if err := pathpreflight.RejectSymlinkedExistingComponents(dir, "permanent run intent directory", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, permanentAgentLock)
	if err := pathpreflight.PreflightFile(path, "permanent agent lock", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	lock, err := awconfig.TryLockExclusive(path)
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return nil, refuse("permanent_agent_starting", "%s is being started already. It has one run at a time.", address)
	}
	if err != nil {
		return nil, fmt.Errorf("lock the permanent agent: %w", err)
	}
	return func() { _ = lock.Close() }, nil
}

// openRuns are the runs recorded in the agent's home that are not known to
// have ended.
func openRuns(home standinghome.Home, resident string) ([]permanentRunIntent, error) {
	entries, err := os.ReadDir(permanentRunsDir(home))
	if err != nil {
		return nil, err
	}
	var open []permanentRunIntent
	for _, entry := range entries {
		id, isRecord := strings.CutSuffix(entry.Name(), ".json")
		if !isRecord {
			continue
		}
		raw, err := readSeatBindingPrivateFileBytes(filepath.Join(permanentRunsDir(home), entry.Name()), seatBindingInputMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("read the record of an earlier run: %w", err)
		}
		var saved permanentRunIntent
		if err := decodePermanentRun(raw, &saved); err != nil {
			return nil, fmt.Errorf("decode the record of an earlier run: %w", err)
		}
		if saved.RunID != id || saved.Binding.ResidentDID != resident {
			return nil, refuse("permanent_run_store_unavailable", "The record %s is not of this agent's own run.", entry.Name())
		}
		if !saved.closed() {
			open = append(open, saved)
		}
	}
	return open, nil
}

// serviceAwayError is a service that gave no answer, or a failure of its own.
type serviceAwayError struct{ cause error }

func (e *serviceAwayError) Error() string { return e.cause.Error() }
func (e *serviceAwayError) Unwrap() error { return e.cause }

func serviceAnswer(err error) error {
	if status, answered := awid.HTTPStatusCode(err); err != nil && (!answered || status >= http.StatusInternalServerError) {
		return &serviceAwayError{err}
	}
	return err
}

// endRuns ends the grants that runs left and closes their records. The agent's
// own key asks, so it needs neither a run's session key nor a declaration that
// still stands. Only a grant with the ID or the key of one of these records is
// ended: one that somebody made by hand stays.
func (o permanentRunOwner) endRuns(ctx context.Context, selection permanentResidentSelection, binding permanentRunBinding, runs []permanentRunIntent) error {
	var client *aweb.Client
	var listed *aweb.IdentityGrantListResponse
	for _, run := range runs {
		// The team has moved to another service since: this one cannot answer
		// for that run's grant.
		if run.Binding.ServiceURL != binding.ServiceURL {
			continue
		}
		if client == nil {
			var err error
			client, _, err = signedTeamClient(ctx, selection.Home, binding.TeamID, func(signed standinghome.SignedService) error {
				return checkPermanentResident(signed, binding)
			})
			if err != nil {
				return err
			}
		}
		if run.Phase == runPending && listed == nil {
			var err error
			if listed, err = client.ListIdentityGrants(ctx); err != nil {
				return serviceAnswer(err)
			}
		}
		if err := o.endRun(ctx, selection, client, listed, run.permanentRunRequest); err != nil {
			return err
		}
	}
	return nil
}

func (o permanentRunOwner) endRun(ctx context.Context, selection permanentResidentSelection, client *aweb.Client, listed *aweb.IdentityGrantListResponse, run permanentRunRequest) error {
	intent, err := awaitPermanentRun(ctx, selection.Home, run)
	if err != nil {
		return err
	}
	defer intent.close()
	switch intent.Phase {
	case runRevoked, runAbsent:
		return nil
	case runStaged:
		return intent.save(runAbsent, "")
	}
	var grant *aweb.IdentityGrantView
	if intent.GrantID != "" {
		grant, err = client.IdentityGrantStatus(ctx, intent.GrantID)
		if status, _ := awid.HTTPStatusCode(err); status == http.StatusNotFound {
			// The service has no such grant of this agent's.
			return intent.saveEnded(selection.Home, intent.GrantID)
		}
		if err != nil {
			return serviceAnswer(err)
		}
	} else {
		for k := range listed.Grants {
			if listed.Grants[k].GrantDIDKey == intent.SessionDID {
				grant = &listed.Grants[k]
			}
		}
		if grant == nil {
			return intent.closeUnanswered()
		}
	}
	if err := intent.ownsGrant(grant); err != nil {
		return err
	}
	if grant.RevokedAt == "" {
		outcome, _, err := requestGrantRevocation(ctx, client, grant.GrantID, run.Binding.TeamID)
		if outcome != revocationConfirmed {
			return permanentRunPending(err)
		}
		crashtest.Checkpoint("permanent-run-revoke-confirmed", intent.path)
	}
	return intent.saveEnded(selection.Home, grant.GrantID)
}

// awaitPermanentRun is lockPermanentRun of a run already recorded. The
// machine's custody holds that lock for a moment every few seconds, and longer
// while it restores the agent's custody, so it is waited for.
func awaitPermanentRun(ctx context.Context, home standinghome.Home, run permanentRunRequest) (*permanentRunIntent, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for {
		intent, err := lockPermanentRun(home, run, false)
		if !errors.Is(err, awconfig.ErrLockUnavailable) {
			return intent, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// heldGrant is the grant that the working home of req still holds, of one of
// the agent's open runs in the same team and service.
func heldGrant(req permanentRunMint, open []permanentRunIntent) *permanentRunResult {
	state, err := awconfig.LoadGrantHome(req.grantHome())
	if err != nil {
		return nil
	}
	for _, run := range open {
		same := run.Binding
		same.DefinitionCommit = req.Binding.DefinitionCommit
		if run.Phase == runMinted && run.GrantID == state.GrantID && run.RuntimeHome == req.RuntimeHome && same == req.Binding {
			return &permanentRunResult{Status: "kept", RunID: run.RunID, GrantID: run.GrantID, GrantHome: req.grantHome(), Scopes: state.Scopes}
		}
	}
	return nil
}

// clearPermanentSeat takes the ended run's key, grant and apps out of its
// working home, for the next one's.
func clearPermanentSeat(seat string) error {
	if err := pathpreflight.RejectSymlinkedExistingComponents(seat, "permanent grant home", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return err
	}
	if _, err := os.Lstat(seat); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(seat, standinghome.MarkerFile))
	if err != nil {
		return err
	}
	defer lock.Close()
	for _, name := range []string{standinghome.GrantFile, standinghome.GrantRegistryFile, standinghome.GrantSigningKeyFile} {
		if err := os.Remove(filepath.Join(seat, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(standinghome.SeatChainPath(seat)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(seatAppsRoot(seat))
}
