package standinghome

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"reflect"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// StoreMemberStanding publishes only evidence for the exact selection that
// acquired it. No lock spans the network read. Evidence is not authority and
// does not change the credential projection or restart the signed lifetime.
func StoreMemberStanding(home Home, expected SignedService, evidence *awid.CachedMemberStanding) error {
	return storeStanding(home, expected, evidence, func(current SignedService, fingerprint string, membership *awconfig.TeamMembership) error {
		if _, err := awid.VerifyMemberStanding([]byte(evidence.Statement), current.Registry, evidence.RegistryKey, fingerprint, current.Certificate.MemberDIDKey, time.Now()); err != nil {
			return err
		}
		membership.Standing = evidence
		return nil
	})
}

// StoreIdentityStanding publishes the cross-issuer ID statement as
// StoreMemberStanding publishes the team statement: only for the exact
// selection that acquired it, and only when it still binds the installed ID
// certificate's digest, the home's key and the identity's own registry, which
// is not the team's.
func StoreIdentityStanding(home Home, expected SignedService, evidence *awid.CachedMemberStanding) error {
	return storeStanding(home, expected, evidence, func(current SignedService, _ string, membership *awconfig.TeamMembership) error {
		if awid.SameRegistryOrigin(current.IdentityRegistry, current.Registry) {
			return fmt.Errorf("the team's registry is the identity's own: its team statement covers admission")
		}
		installed, ok, err := RegisteredCertificate(current.Identity, current.Chain)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("the installed ID chain names no registered identity")
		}
		acquired, ok, err := RegisteredCertificate(expected.Identity, expected.Chain)
		if err != nil || !ok {
			return fmt.Errorf("the selection that acquired the ID statement names no registered identity of its own")
		}
		digest, err := awid.IDCertificateSHA256(installed.Signed())
		if err != nil {
			return err
		}
		if previous, err := awid.IDCertificateSHA256(acquired.Signed()); err != nil || previous != digest || !reflect.DeepEqual(current.Chain, expected.Chain) {
			return fmt.Errorf("the installed ID certificate changed while acquiring its statement; run the command again")
		}
		memberDID := awid.ComputeDIDKey(current.SigningKey.Public().(ed25519.PublicKey))
		if _, err := awid.VerifyMemberStanding([]byte(evidence.Statement), current.IdentityRegistry, evidence.RegistryKey, digest, memberDID, time.Now()); err != nil {
			return err
		}
		membership.IdentityStanding = evidence
		return nil
	})
}

// storeStanding rechecks, under the home's exclusive lock, that the
// selection is the one that acquired evidence, lets accept verify it and set
// it on the membership, and saves the membership.
func storeStanding(home Home, expected SignedService, evidence *awid.CachedMemberStanding, accept func(current SignedService, fingerprint string, membership *awconfig.TeamMembership) error) error {
	if home.State != StateStanding || evidence == nil {
		return fmt.Errorf("a resolved standing home and its evidence are required")
	}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, MarkerFile))
	if err != nil {
		return err
	}
	defer lock.Close()
	// A reading made without a service (LoadSignedMember) is rechecked as
	// one; a service bound since is a change, refused below.
	current, err := readServiceLocked(home, expected.Team, true, expected.Base == "")
	if err != nil {
		return err
	}
	fingerprint, err := awid.TeamCertificateFingerprint(current.Certificate)
	if err != nil {
		return err
	}
	previous, err := awid.TeamCertificateFingerprint(expected.Certificate)
	if err != nil {
		return err
	}
	if current.Service != expected.Service || current.Membership.CertPath != expected.Membership.CertPath || fingerprint != previous || !bytes.Equal(current.SigningKey, expected.SigningKey) {
		return fmt.Errorf("the selected membership, registry or credential changed while acquiring standing; run the command again")
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return err
	}
	if err := accept(current, fingerprint, state.Membership(expected.Team)); err != nil {
		return err
	}
	return awconfig.SaveTeamStateToIdentityHome(home.Root, state)
}
