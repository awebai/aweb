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

func OpenFounderTeamAuthority(home, teamID string) (FounderTeamAuthority, error) {
	var none FounderTeamAuthority
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil || name != "admin" {
		return none, refuse("founder_team_mismatch", "The original founder home can authorise only its exact admin team; select that team explicitly.")
	}
	if err := protected(home, true); err != nil {
		return none, err
	}
	if err := protected(filepath.Join(home, "founder.json"), false); err != nil {
		return none, err
	}
	op, done, err := begin(Options{Home: home, Domain: domain}, false)
	if err != nil {
		return none, err
	}
	fail := func(err error) (FounderTeamAuthority, error) { done(); return none, err }
	s := op.state
	if !s.Completed {
		return fail(refuse("founder_incomplete", "Finish the original founding and its current verification before using its admin team key."))
	}
	if teamID != "admin:"+s.Domain || s.AdminCertificate == nil || s.AdminCertificate.Team != teamID || s.AdminCertificate.TeamDIDKey != s.AdminDID {
		return fail(refuse("founder_team_mismatch", "The requested team differs from the retained founding's admin team; no other authority was opened."))
	}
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
	closed := false
	close := func() {
		if !closed {
			closed = true
			clear(key)
			done()
		}
	}
	return FounderTeamAuthority{TeamID: teamID, Domain: s.Domain, Registry: s.Registry, Key: key, Close: close}, nil
}
