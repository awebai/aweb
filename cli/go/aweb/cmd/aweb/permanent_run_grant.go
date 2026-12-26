package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/crashtest"
	"github.com/awebai/aw/aweb/internal/grantapps"
)

// A permanent agent does in its team what any other agent does: the
// normal-agent list of docs/identity.md, "Session grants".
var permanentWorkerScopes = []string{
	"mail.read", "mail.send", "chat.read", "chat.send", "events.read",
	"coord.read", "coord.write", "presence.write", "contacts.read", "contacts.write",
}

type permanentRunRequest struct {
	Binding     permanentRunBinding `json:"binding"`
	RunID       string              `json:"run_id"`
	RuntimeHome string              `json:"runtime_home"`
}

type permanentRunMint struct {
	permanentRunRequest
	GrantHome string `json:"grant_home"`
}

type permanentRunRelease struct {
	permanentRunRequest
	GrantID string `json:"grant_id,omitempty"`
}

type permanentRunResult struct {
	Status    string   `json:"status"`
	RunID     string   `json:"run_id"`
	GrantID   string   `json:"grant_id,omitempty"`
	GrantHome string   `json:"grant_home,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	// Of a start: the declaration it ran under and, when it kept the grant
	// before, why.
	Binding *permanentRunBinding `json:"binding,omitempty"`
	Reason  string               `json:"reason,omitempty"`
}

func (o permanentRunOwner) mint(ctx context.Context, req permanentRunMint) (permanentRunResult, error) {
	if err := req.validate(); err != nil {
		return permanentRunResult{}, err
	}
	if req.GrantHome != req.grantHome() {
		return permanentRunResult{}, usage("permanent run grant_home must be the fixed grant home under runtime_home")
	}
	selection, err := o.selected(req.Binding)
	if err != nil {
		return permanentRunResult{}, err
	}
	intent, err := lockPermanentRun(selection.Home, req.permanentRunRequest, true)
	if err != nil {
		return permanentRunResult{}, err
	}
	defer intent.close()
	if intent.closed() {
		return permanentRunResult{}, refuse("permanent_run_closed", "This permanent run was already released.")
	}
	if err := o.requireApplied(ctx, req.Binding); err != nil {
		return permanentRunResult{}, err
	}
	client, signed, teamKey, err := o.currentResident(ctx, selection, req.Binding)
	if err != nil {
		return permanentRunResult{}, err
	}
	if err := intent.checkCustodyIssuer(signed.Certificate.CertificateID); err != nil {
		return permanentRunResult{}, err
	}
	if o.custody == nil {
		if err := checkPermanentCustody(ctx, selection, signed); err != nil {
			return permanentRunResult{}, err
		}
	}
	key, err := intent.sessionKey()
	if err != nil {
		return permanentRunResult{}, err
	}
	if o.custody != nil {
		if err := o.admitCustody(ctx, &selection, signed, intent); err != nil {
			return permanentRunResult{}, err
		}
	}
	var view *aweb.IdentityGrantView
	if intent.Phase == runStaged {
		crashtest.Checkpoint("permanent-run-key-staged", intent.path)
		if err := o.requireApplied(ctx, req.Binding); err != nil {
			return permanentRunResult{}, err
		}
		if err := o.recheckActor(); err != nil {
			return permanentRunResult{}, err
		}
		const beforeMint = "permanent-run-before-mint"
		if o.retainActor != nil {
			crashtest.Checkpoint(beforeMint, intent.path)
		}
		// The phase is committed before dispatch. A retry in runPending can
		// read back this effect, but can't create a second grant after a
		// release has revoked the first one. For the foreground owner this
		// local transition authorizes dispatch under the retained selection.
		if err := withHomeLock(selection.Home, func() error {
			if err := requireSelectedResident(selection.Home, signed, "no grant was minted"); err != nil {
				return err
			}
			return o.withRetainedActor(ctx, "the grant mint could be dispatched", func() error {
				intent.IssuerCertificateID = signed.Certificate.CertificateID
				return intent.save(runPending, "")
			})
		}); err != nil {
			return permanentRunResult{}, err
		}
		// Untagged foreground calls have already passed their checkpoint.
		// Keep the original pending-phase interruption for the other owners.
		if o.retainActor == nil {
			crashtest.Checkpoint(beforeMint, intent.path)
		}
		view, err = client.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{
			GrantDIDKey: intent.SessionDID, Scopes: permanentWorkerScopes,
			NeverExpires: true, Label: intent.RunID,
		})
		if err != nil {
			return permanentRunResult{}, permanentRunPending(err)
		}
		if err := intent.checkGrant(view); err != nil {
			return permanentRunResult{}, permanentRunPending(err)
		}
		crashtest.Checkpoint("permanent-run-mint-confirmed", intent.path)
	} else {
		view, err = intent.findGrant(ctx, client)
		if err != nil {
			return permanentRunResult{}, err
		}
	}
	checked, err := client.IdentityGrantStatus(ctx, view.GrantID)
	if err != nil {
		return permanentRunResult{}, permanentRunPending(err)
	}
	if err := intent.checkGrant(checked); err != nil || checked.GrantID != view.GrantID || checked.Label != intent.RunID {
		return permanentRunResult{}, permanentRunPending(errors.Join(err, errors.New("the grant status did not match the run")))
	}
	if checked.EffectiveStatus != "active" {
		return permanentRunResult{}, refuse("permanent_grant_inactive", "Grant %s is %s.", checked.GrantID, checked.EffectiveStatus)
	}
	if err := o.requireApplied(ctx, req.Binding); err != nil {
		return permanentRunResult{}, err
	}
	if err := provePermanentCustody(ctx, selection, signed, intent, key, checked.GrantID); err != nil {
		return permanentRunResult{}, permanentRunPending(err)
	}
	if err := o.recheckActor(); err != nil {
		return permanentRunResult{}, permanentRunPending(err)
	}
	binding := req.Binding
	state := awconfig.GrantHome{
		Version: awconfig.GrantHomeSchemaVersion, GrantID: checked.GrantID, TeamID: binding.TeamID,
		Subject: awconfig.GrantSubject{
			DIDAW: binding.ResidentDID, DIDKey: signed.Certificate.MemberDIDKey,
			Address: binding.Address, Alias: signed.Certificate.Alias,
		},
		Scopes: permanentWorkerScopes, ExpiresAt: checked.ExpiresAt,
		AwebURL: signed.Base, MintedAt: checked.IssuedAt, TeamDIDKey: teamKey,
	}
	state.Custody.SocketPath = selection.CustodySocket
	// The run calls the apps that the agent's team has installed. They are
	// fixed for this grant once: a repeated mint keeps them.
	var apps map[string]grantapps.App
	_, err = grantapps.Load(selection.Home.Root, state.GrantID)
	fixed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return permanentRunResult{}, permanentRunPending(fmt.Errorf("read the apps of this grant: %w", err))
	}
	if !fixed {
		var sources map[string]*teamApp
		apps, sources = teamGrantApps(ctx, client, binding.TeamID, grantapps.DeniedOrigins(signed.Base, signed.Registry),
			reservedRootCommandNames(newRootCommand(io.Discard, io.Discard)), func(format string, args ...any) {
				fmt.Fprintf(os.Stderr, format+"\n", args...)
			})
		if err := saveSeatManifests(req.GrantHome, binding.TeamID, sources); err != nil {
			return permanentRunResult{}, permanentRunPending(fmt.Errorf("write the apps of this run: %w", err))
		}
	}
	if err := withHomeLock(selection.Home, func() error {
		if err := requireSelectedResident(selection.Home, signed, "the grant was not handed to the runtime"); err != nil {
			return err
		}
		if len(apps) > 0 {
			if err := grantapps.Save(selection.Home.Root, &grantapps.Snapshot{
				Version: grantapps.SnapshotVersion, GrantID: state.GrantID, TeamID: binding.TeamID, Apps: apps,
			}); err != nil {
				return err
			}
		}
		return intent.save(runMinted, state.GrantID)
	}); err != nil {
		return permanentRunResult{}, permanentRunPending(err)
	}
	crashtest.Checkpoint("permanent-run-before-seat", intent.path)
	if err := o.withRetainedActor(ctx, "the worker seat could be published", func() error {
		return intent.completeSeat(key, signed.Registry, signed.IdentityRegistry, &state)
	}); err != nil {
		return permanentRunResult{}, permanentRunPending(err)
	}
	return permanentRunResult{
		Status: "ready", RunID: req.RunID, GrantID: state.GrantID, GrantHome: req.GrantHome,
		Scopes: slices.Clone(permanentWorkerScopes),
	}, nil
}

// release ends every run of the working home that req names, whichever start
// made it, and takes their key out of that home. It needs no declaration that
// still stands. A request whose answer was lost is left to the agent's record,
// which its next start reads: it does not hold the home.
func (o permanentRunOwner) release(ctx context.Context, req permanentRunRelease) (permanentRunResult, error) {
	if err := req.validate(); err != nil {
		return permanentRunResult{}, err
	}
	if req.GrantID != "" && !permanentRunUUID.MatchString(req.GrantID) {
		return permanentRunResult{}, usage("permanent run release requires a canonical grant_id when supplied")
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
	recorded := func() (phase, grantID string, err error) {
		named, err := awaitPermanentRun(ctx, selection.Home, req.permanentRunRequest)
		if err != nil {
			return "", "", err
		}
		defer named.close()
		if named.Phase == "" {
			return "", "", missingPermanentRun()
		}
		return named.Phase, named.GrantID, nil
	}
	// A start that died before it wrote its record left nothing of its own.
	_, held, err := recorded()
	if err != nil && (refusalCode(err) != "permanent_run_missing" || req.GrantID != "") {
		return permanentRunResult{}, err
	}
	if req.GrantID != "" && held != "" && req.GrantID != held {
		return permanentRunResult{}, wrongPermanentGrant()
	}
	open, err := openRuns(selection.Home, req.Binding.ResidentDID)
	if err != nil {
		return permanentRunResult{}, err
	}
	open = slices.DeleteFunc(open, func(run permanentRunIntent) bool { return run.RuntimeHome != req.RuntimeHome })
	if err := o.recheckActor(); err != nil {
		return permanentRunResult{}, err
	}
	if err := o.endRuns(ctx, selection, req.Binding, open); err != nil {
		return permanentRunResult{}, permanentRunPending(err)
	}
	result := permanentRunResult{Status: "absent", RunID: req.RunID}
	phase, held, err := recorded()
	if err != nil && refusalCode(err) != "permanent_run_missing" {
		return permanentRunResult{}, err
	}
	if phase == runRevoked {
		result.Status, result.GrantID = "revoked", held
	}
	if req.GrantID != "" && req.GrantID != result.GrantID {
		return permanentRunResult{}, wrongPermanentGrant()
	}
	return result, clearPermanentSeat(req.grantHome())
}

func missingPermanentRun() error {
	return refuse("permanent_run_missing", "The resident has no intent for this exact run.")
}

func wrongPermanentGrant() error {
	return refuse("permanent_grant_mismatch", "The supplied grant does not belong to this permanent run.")
}

func permanentRunPending(err error) error {
	r := refuse("permanent_run_pending", "The permanent run's grant outcome is unconfirmed. Keep the receipt and grant home.")
	r.exit = 1
	if err != nil {
		return fmt.Errorf("%w (%v)", r, err)
	}
	return r
}

// permanentGrantDir is where, in its agent's home, a permanent run's grant is.
const permanentGrantDir = ".aweb-permanent-grant"

func (req permanentRunRequest) grantHome() string {
	return filepath.Join(req.RuntimeHome, permanentGrantDir)
}

func (req permanentRunRequest) validate() error {
	if !permanentRunUUID.MatchString(req.RunID) || !filepath.IsAbs(req.RuntimeHome) || filepath.Clean(req.RuntimeHome) != req.RuntimeHome ||
		req.RuntimeHome == string(os.PathSeparator) || len(req.RuntimeHome) > seatBindingMaxPathBytes {
		return usage("permanent run requires its canonical run UUID and absolute runtime_home")
	}
	if req.Binding.ResidentDID == "" || req.Binding.OwnerDID == "" || req.Binding.TeamID == "" ||
		req.Binding.Address == "" || req.Binding.DefinitionCommit == "" || req.Binding.RegistryURL == "" || req.Binding.ServiceURL == "" {
		return usage("permanent run requires its complete prepared binding")
	}
	return nil
}
