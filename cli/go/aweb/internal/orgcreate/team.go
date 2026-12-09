package orgcreate

import (
	"crypto/ed25519"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
)

// FounderTeamAuthority opens only the retained admin key of one completed
// founding. It supplies no current DNS/registry or membership verdict: the
// caller must check the team's pin and current authority before its act.
type FounderTeamAuthority struct {
	TeamID, Domain, Registry string
	Key                      ed25519.PrivateKey
	Close                    func()
}

// FounderTeam is one completed founding's admin team, held under the
// founder lock without its key: what a writer of the founder home's own
// records needs, and nothing that signs.
type FounderTeam struct {
	TeamID, Domain, Registry string
	Close                    func()
}

// LockFounderTeam holds the founder lock of home for its exact admin team,
// as OpenFounderTeamAuthority does, without reading the admin key.
func LockFounderTeam(home, teamID string) (FounderTeam, error) {
	op, done, err := openFounderTeam(home, teamID)
	if err != nil {
		return FounderTeam{}, err
	}
	return FounderTeam{TeamID: teamID, Domain: op.state.Domain, Registry: op.state.Registry, Close: closeOnce(done)}, nil
}

func OpenFounderTeamAuthority(home, teamID string) (FounderTeamAuthority, error) {
	var none FounderTeamAuthority
	op, done, err := openFounderTeam(home, teamID)
	if err != nil {
		return none, err
	}
	fail := func(err error) (FounderTeamAuthority, error) { done(); return none, err }
	s := op.state
	// The path may be an explicitly retained preprovisioned key reference from
	// direct create; it is protected by the same owner as HOME/admin.key.
	key, err := loadKey(s.AdminKey)
	if err != nil {
		return fail(err)
	}
	if did(key) != s.AdminDID {
		clear(key)
		return fail(refuse("founder_team_key_changed", "The retained admin key differs from the original team key; restore that original or use its current authorised holder."))
	}
	close := closeOnce(func() { clear(key); done() })
	return FounderTeamAuthority{TeamID: teamID, Domain: s.Domain, Registry: s.Registry, Key: key, Close: close}, nil
}

// openFounderTeam takes home's founder lock and reads its founding, which
// must be completed and whose admin team must be exactly teamID. The caller
// releases the lock with done.
func openFounderTeam(home, teamID string) (*operation, func(), error) {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil || name != "admin" {
		return nil, nil, refuse("founder_team_mismatch", "The original founder home can authorise only its exact admin team; select that team explicitly.")
	}
	if err := protected(home, true); err != nil {
		return nil, nil, err
	}
	if err := protected(filepath.Join(home, "founder.json"), false); err != nil {
		return nil, nil, err
	}
	op, done, err := begin(Options{Home: home, Domain: domain}, false)
	if err != nil {
		return nil, nil, err
	}
	s := op.state
	if !s.Completed {
		done()
		return nil, nil, refuse("founder_incomplete", "Finish the original founding and its current verification before using its admin team key.")
	}
	if teamID != "admin:"+s.Domain || s.AdminCertificate == nil || s.AdminCertificate.Team != teamID || s.AdminCertificate.TeamDIDKey != s.AdminDID {
		done()
		return nil, nil, refuse("founder_team_mismatch", "The requested team differs from the retained founding's admin team; no other authority was opened.")
	}
	return op, done, nil
}

// closeOnce is done, safe to call more than once.
func closeOnce(done func()) func() {
	closed := false
	return func() {
		if !closed {
			closed = true
			done()
		}
	}
}
