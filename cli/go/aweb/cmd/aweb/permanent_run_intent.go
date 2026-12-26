package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/crashtest"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

var permanentRunUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const (
	runStaged  = "staged"
	runPending = "pending"
	runMinted  = "minted"
	runRevoked = "revoked"
	runAbsent  = "absent"
)

type permanentRunIntent struct {
	permanentRunRequest
	SessionDID          string               `json:"session_did_key"`
	IssuerCertificateID string               `json:"issuer_certificate_id,omitempty"`
	Phase               string               `json:"phase"`
	GrantID             string               `json:"grant_id,omitempty"`
	Custody             *permanentRunCustody `json:"custody,omitempty"`

	path  string
	close func() error
}

// The run lock serializes dispatch and release for this UUID. It is separate
// from the standing home's credential lock, which isn't held across I/O.
func lockPermanentRun(home standinghome.Home, req permanentRunRequest, create bool) (*permanentRunIntent, error) {
	dir := filepath.Join(home.Root, grantsDir, "permanent-runs")
	if err := pathpreflight.RejectSymlinkedExistingComponents(dir, "permanent run intent directory", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := os.Lstat(dir)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, missingPermanentRun()
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, refuse("permanent_run_store_unavailable", "The protected permanent run directory must have mode 0700.")
	}
	path := filepath.Join(dir, req.RunID+".json")
	if err := pathpreflight.PreflightFile(path+".lock", "permanent run lock", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	lock, err := awconfig.TryLockExistingExclusive(path + ".lock")
	if create && errors.Is(err, os.ErrNotExist) {
		lock, err = awconfig.TryLockExclusive(path + ".lock")
	}
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, missingPermanentRun()
	}
	if err != nil {
		return nil, fmt.Errorf("lock the permanent run intent: %w", err)
	}
	intent := &permanentRunIntent{permanentRunRequest: req, path: path, close: lock.Close}
	raw, err := readSeatBindingPrivateFileBytes(path, seatBindingInputMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return intent, nil
	}
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("read the permanent run intent: %w", err)
	}
	var saved permanentRunIntent
	if err := decodePermanentRun(raw, &saved); err != nil {
		lock.Close()
		return nil, fmt.Errorf("decode the permanent run intent: %w", err)
	}
	if saved.permanentRunRequest != req {
		lock.Close()
		return nil, refuse("permanent_run_mismatch", "The retained permanent run differs from this binding or runtime home.")
	}
	if err := saved.checkPhase(); err != nil {
		lock.Close()
		return nil, err
	}
	saved.path, saved.close = path, lock.Close
	return &saved, nil
}

func (i *permanentRunIntent) checkPhase() error {
	if i.Custody != nil && !i.Custody.valid() {
		return refuse("permanent_run_store_unavailable", "The retained run's custody dependency is invalid.")
	}
	if _, err := (&awid.DIDKeyResolver{}).Resolve(context.Background(), i.SessionDID); err == nil {
		switch i.Phase {
		case runStaged, runAbsent:
			if i.GrantID == "" && i.IssuerCertificateID == "" {
				return nil
			}
		case runPending:
			if i.GrantID == "" && permanentRunUUID.MatchString(i.IssuerCertificateID) {
				return nil
			}
		case runMinted, runRevoked:
			if permanentRunUUID.MatchString(i.GrantID) && permanentRunUUID.MatchString(i.IssuerCertificateID) {
				return nil
			}
		}
	}
	return refuse("permanent_run_store_unavailable", "The retained run's phase or grant evidence is invalid.")
}

func (i *permanentRunIntent) save(phase, grantID string) error {
	next := *i
	next.Phase, next.GrantID = phase, grantID
	if err := next.checkPhase(); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := awid.AtomicWriteFile(i.path, raw); err != nil {
		return err
	}
	*i = next
	return nil
}

// requestOutlives is how long a mint whose answer was lost may still make its
// grant. The service takes a signature for five minutes only, but no clock
// bounds when a request that it took is committed (aweb-fable 23484012).
const requestOutlives = 24 * time.Hour

// closeUnanswered closes a run for whose request the service lists no grant,
// once that request can make none any more. Until then its record stays open
// and holds nothing up. The record was last written as the request left.
func (i *permanentRunIntent) closeUnanswered() error {
	info, err := os.Stat(i.path)
	if err != nil {
		return err
	}
	if time.Since(info.ModTime()) < requestOutlives {
		return nil
	}
	next := *i
	next.IssuerCertificateID = ""
	if err := next.save(runAbsent, ""); err != nil {
		return err
	}
	*i = next
	return nil
}

// saveEnded closes a run whose grant has ended, and takes away what the
// agent's home kept for that grant: the team's apps as the run had them.
func (i *permanentRunIntent) saveEnded(home standinghome.Home, grantID string) error {
	if err := i.save(runRevoked, grantID); err != nil {
		return err
	}
	return grantapps.Remove(home.Root, grantID)
}

func (i *permanentRunIntent) closed() bool {
	return i.Phase == runRevoked || i.Phase == runAbsent
}

// The only durable private key is the worker's existing grant-signing.key.
// An interrupted staged intent can replace a missing key because dispatch
// is possible only after the journal has advanced to pending.
func (i *permanentRunIntent) sessionKey() (ed25519.PrivateKey, error) {
	seat := i.grantHome()
	if err := pathpreflight.RejectSymlinkedExistingComponents(seat, "permanent grant home", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	info, err := os.Stat(i.RuntimeHome)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return nil, usage("permanent run requires an existing protected runtime home")
	}
	if err := standinghome.WriteMarker(seat); err != nil {
		return nil, err
	}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(seat, standinghome.MarkerFile))
	if err != nil {
		return nil, err
	}
	defer lock.Close()

	entries, err := os.ReadDir(seat)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case standinghome.MarkerFile, standinghome.GrantSigningKeyFile, standinghome.GrantFile, standinghome.GrantRegistryFile:
		default:
			return nil, refuse("permanent_grant_home_conflict", "The fixed grant home contains unrelated material.")
		}
	}
	pin, _, err := standinghome.ReadGrantRegistry(seat, i.Binding.TeamID)
	if err == nil {
		if i.Phase != runMinted {
			return nil, refuse("permanent_grant_home_conflict", "The fixed grant home already contains another mint’s registry pin.")
		}
		if pin != i.Binding.RegistryURL {
			return nil, refuse("permanent_grant_registry_mismatch", "The grant home holds a registry pin that does not match this minted run.")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	path := awconfig.GrantHomeSigningKeyPath(seat)
	key, err := awid.LoadSigningKey(path)
	if err == nil {
		if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != i.SessionDID {
			return nil, refuse("permanent_grant_home_conflict", "The fixed grant home holds a key for another run.")
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if i.Phase != "" && i.Phase != runStaged {
		return nil, permanentRunPending(errors.New("the run's staged session key is missing"))
	}
	if _, err := os.Lstat(awconfig.GrantHomeStatePath(seat)); !errors.Is(err, os.ErrNotExist) {
		return nil, refuse("permanent_grant_home_conflict", "The fixed grant home already contains grant state.")
	}
	public, private, err := awid.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	i.SessionDID = awid.ComputeDIDKey(public)
	if err := i.save(runStaged, ""); err != nil {
		return nil, err
	}
	if err := awid.SaveSigningKeyExclusive(path, private); err != nil {
		return nil, err
	}
	return private, nil
}

func (i *permanentRunIntent) completeSeat(key ed25519.PrivateKey, signed standinghome.SignedService, state *awconfig.GrantHome) error {
	seat := i.grantHome()
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(seat, standinghome.MarkerFile))
	if err != nil {
		return err
	}
	defer lock.Close()
	current, err := awid.LoadSigningKey(awconfig.GrantHomeSigningKeyPath(seat))
	if err != nil {
		return err
	}
	if !current.Equal(key) {
		return refuse("permanent_grant_home_conflict", "The run's staged session key changed.")
	}
	pin, identityPin, pinErr := standinghome.ReadGrantRegistry(seat, state.TeamID)
	if pinErr == nil && (pin != signed.Registry || identityPin != signed.IdentityRegistry) {
		return refuse("permanent_grant_registry_mismatch", "The grant home's registry pin differs from the resident's verified registry.")
	}
	if pinErr != nil && !errors.Is(pinErr, os.ErrNotExist) {
		return pinErr
	}
	existing, err := awconfig.LoadGrantHome(seat)
	if err == nil {
		if pinErr != nil || !reflect.DeepEqual(existing, state) {
			return refuse("permanent_grant_home_conflict", "The published grant home differs from the run's grant or registry.")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if pinErr != nil {
		if err := standinghome.WriteSeatChain(seat, signed.Chain); err != nil {
			return err
		}
		if err := standinghome.WriteGrantRegistry(seat, signed.Registry, signed.IdentityRegistry); err != nil {
			return err
		}
	}
	crashtest.Checkpoint("permanent-run-pin-written", i.path)
	return awconfig.SaveGrantHomeTo(awconfig.GrantHomeStatePath(seat), state)
}

// ownsGrant holds when view is this run's grant: all that ending it needs.
// What the grant allows is no matter there, so a run made when the scopes were
// others can always be ended.
func (i *permanentRunIntent) ownsGrant(view *aweb.IdentityGrantView) error {
	if view == nil || !permanentRunUUID.MatchString(view.GrantID) ||
		(i.GrantID != "" && i.GrantID != view.GrantID) || view.GrantDIDKey != i.SessionDID ||
		view.TeamID != i.Binding.TeamID || view.SubjectDIDAW != i.Binding.ResidentDID {
		return wrongPermanentGrant()
	}
	return nil
}

// checkGrant holds when view is this run's grant and allows what a run needs.
func (i *permanentRunIntent) checkGrant(view *aweb.IdentityGrantView) error {
	if err := i.ownsGrant(view); err != nil {
		return err
	}
	if !slices.Equal(view.Scopes, permanentWorkerScopes) || view.ExpiresAt != "never" {
		return wrongPermanentGrant()
	}
	return nil
}

func (i *permanentRunIntent) findGrant(ctx context.Context, client *aweb.Client) (*aweb.IdentityGrantView, error) {
	listed, err := client.ListIdentityGrants(ctx)
	if err != nil {
		return nil, permanentRunPending(err)
	}
	var found *aweb.IdentityGrantView
	for k := range listed.Grants {
		view := &listed.Grants[k]
		if view.GrantDIDKey != i.SessionDID {
			continue
		}
		if found != nil || view.Label != i.RunID {
			return nil, wrongPermanentGrant()
		}
		if err := i.ownsGrant(view); err != nil {
			return nil, err
		}
		found = view
	}
	if found == nil {
		return nil, permanentRunPending(errors.New("the resident's grants contain no matching session key"))
	}
	return found, nil
}
