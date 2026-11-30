package standinghome

import (
	"bytes"
	"fmt"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// StoreMemberStanding publishes only evidence for the exact selection that
// acquired it. No lock spans the network read. Evidence is not authority and
// does not change the credential projection or restart the signed lifetime.
func StoreMemberStanding(home Home, expected SignedService, evidence *awid.CachedMemberStanding) error {
	if home.State != StateStanding || evidence == nil {
		return fmt.Errorf("a resolved standing home and its evidence are required")
	}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, MarkerFile))
	if err != nil {
		return err
	}
	defer lock.Close()
	current, err := readServiceLocked(home, expected.Team, true)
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
	if _, err := awid.VerifyMemberStanding([]byte(evidence.Statement), current.Registry, evidence.RegistryKey, fingerprint, current.Certificate.MemberDIDKey, time.Now()); err != nil {
		return err
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return err
	}
	state.Membership(expected.Team).Standing = evidence
	return awconfig.SaveTeamStateToIdentityHome(home.Root, state)
}
