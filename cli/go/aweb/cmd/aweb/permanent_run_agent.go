package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A permanent agent has one run at a time (product spec section 13). Its runs
// are recorded in its own identity home, so that home's lock decides between
// two starts, whoever makes them: a person, a schedule or a trigger.

const permanentAgentLock = "agent.lock"

// start gives the working home req names a grant for a new run. It first ends
// what the agent's earlier runs left standing, and mints nothing while one of
// them may still have its grant. The framework calls it in a start of that
// home, which it refuses while a session of the home is running: an earlier
// run of the same home is over.
func (o permanentRunOwner) start(ctx context.Context, req permanentRunMint) (permanentRunResult, error) {
	if err := req.validate(); err != nil {
		return permanentRunResult{}, err
	}
	selection, err := o.selected(req.Binding)
	if err != nil {
		return permanentRunResult{}, err
	}
	unlock, err := lockPermanentAgent(selection.Home, req.Binding.Address)
	if err != nil {
		return permanentRunResult{}, err
	}
	defer unlock()
	if err := o.endEarlierRuns(ctx, selection, req.permanentRunRequest); err != nil {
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

// earlierRuns are the agent's recorded runs that are not known to have ended,
// except next.
func earlierRuns(home standinghome.Home, next permanentRunRequest) ([]permanentRunRequest, error) {
	entries, err := os.ReadDir(permanentRunsDir(home))
	if err != nil {
		return nil, err
	}
	var open []permanentRunRequest
	for _, entry := range entries {
		id, isRecord := strings.CutSuffix(entry.Name(), ".json")
		if !isRecord || id == next.RunID {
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
		if saved.RunID != id || saved.Binding.ResidentDID != next.Binding.ResidentDID {
			return nil, refuse("permanent_run_store_unavailable", "The record %s is not of this agent's own run.", entry.Name())
		}
		if !saved.closed() {
			open = append(open, saved.permanentRunRequest)
		}
	}
	return open, nil
}

func (o permanentRunOwner) endEarlierRuns(ctx context.Context, selection permanentResidentSelection, next permanentRunRequest) error {
	open, err := earlierRuns(selection.Home, next)
	if err != nil {
		return err
	}
	for _, run := range open {
		if run.RuntimeHome != next.RuntimeHome {
			if _, err := os.Lstat(run.RuntimeHome); err == nil {
				return refuse("permanent_run_elsewhere", "%s has another working home, %s, and one run at a time. End it first: aweb retire %s.",
					next.Binding.Address, run.RuntimeHome, filepath.Base(run.RuntimeHome))
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := o.endEarlierRun(ctx, selection, run); err != nil {
			return fmt.Errorf("%w (%w)", refuse("permanent_run_not_ended", "The last run of %s may still have its grant, so no new one was started.", next.Binding.Address), err)
		}
	}
	// A retry of this very run goes on with the key it staged.
	if _, err := os.Lstat(filepath.Join(permanentRunsDir(selection.Home), next.RunID+".json")); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return clearPermanentSeat(next.grantHome())
}

// endEarlierRun ends the grant that run left and closes its record. The
// agent's own key asks, so it needs neither the run's session key nor a
// declaration that still stands.
func (o permanentRunOwner) endEarlierRun(ctx context.Context, selection permanentResidentSelection, run permanentRunRequest) error {
	intent, err := lockPermanentRun(selection.Home, run, false)
	if err != nil {
		return err
	}
	defer intent.close()
	if intent.closed() {
		return nil
	}
	if intent.Phase == runStaged {
		return intent.save(runAbsent, "")
	}
	client, _, err := signedTeamClient(ctx, selection.Home, run.Binding.TeamID, func(signed standinghome.SignedService) error {
		return checkPermanentResident(signed, run.Binding)
	})
	if err != nil {
		return err
	}
	listed, err := client.ListIdentityGrants(ctx)
	if err != nil {
		return err
	}
	var grant *aweb.IdentityGrantView
	for k := range listed.Grants {
		if listed.Grants[k].GrantDIDKey == intent.SessionDID {
			grant = &listed.Grants[k]
		}
	}
	if grant == nil {
		if intent.Phase == runMinted {
			return wrongPermanentGrant()
		}
		// The run died before its request reached the service. Its key goes
		// before its record is closed, so a grant that came late is nobody's.
		if err := clearPermanentSeat(run.grantHome()); err != nil {
			return err
		}
		return intent.saveUnminted()
	}
	if err := intent.checkGrant(grant); err != nil {
		return err
	}
	if grant.RevokedAt == "" {
		outcome, _, err := requestGrantRevocation(ctx, client, grant.GrantID, run.Binding.TeamID)
		if outcome != revocationConfirmed {
			return permanentRunPending(err)
		}
	}
	return intent.save(runRevoked, grant.GrantID)
}

// clearPermanentSeat takes the ended run's key and grant out of its working
// home, for the next one's.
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
	return nil
}
