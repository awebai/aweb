package orgcreate

import (
	"crypto/ed25519"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// FounderTeamAuthority opens one team key a completed founding's home
// keeps: its admin team's, or that of a team the home created. It supplies no current DNS/registry or membership verdict: the
// caller must check the team's pin and current authority before its act.
type FounderTeamAuthority struct {
	TeamID, Domain, Registry string
	Key                      ed25519.PrivateKey
	Close                    func()
}

// FounderTeam is one team of a completed founding, held under the
// founder lock without its key: what a writer of the founder home's own
// records needs, and nothing that signs.
type FounderTeam struct {
	TeamID, Domain, Registry string
	Close                    func()
}

// FounderController is a completed founding's namespace controller, which
// creates the domain's teams. It supplies no current DNS or registry
// verdict: the caller checks both before its act.
type FounderController struct {
	Domain, Registry, DID string
	Key                   ed25519.PrivateKey
	// Holder asks the organisation's key holder for the namespace's acts,
	// as the founder, when the holder keeps the key; Key is then nil.
	Holder *HolderAsker
	// The founder: their ID, its key and chain, and their name in the
	// organisation's teams.
	FounderID, FounderDID, MemberName string
	FounderKey                        ed25519.PrivateKey
	Chain                             map[string]any
	Close                             func()
}

// FounderNamespaceAuthority keeps just the namespace controller under the
// completed founding's lock. Address operations do not need the founder's
// signing key or any team key.
type FounderNamespaceAuthority struct {
	Registry, DID string
	Key           ed25519.PrivateKey
	// Holder asks the organisation's key holder for the namespace's acts,
	// as the founder, when the holder keeps the key; Key is then nil.
	Holder  *HolderAsker
	Recheck func() error
	Close   func()
}

func OpenFounderNamespaceAuthority(home, domain string) (FounderNamespaceAuthority, error) {
	op, done, err := openFounding(home, domain)
	if err != nil {
		return FounderNamespaceAuthority{}, err
	}
	if op.state.Holder != "" {
		founder, err := foundingFounderKey(op.state)
		if err != nil {
			done()
			return FounderNamespaceAuthority{}, err
		}
		return FounderNamespaceAuthority{
			Registry: op.state.Registry, DID: op.state.ControllerDID, Holder: op.asker(founder, true),
			Recheck: func() error {
				current, err := foundingFounderKey(op.state)
				clear(current)
				return err
			},
			Close: closeOnce(func() { clear(founder); done() }),
		}, nil
	}
	key, err := foundingNamespaceControllerKey(op.state)
	if err != nil {
		done()
		return FounderNamespaceAuthority{}, err
	}
	return FounderNamespaceAuthority{
		Registry: op.state.Registry, DID: op.state.ControllerDID, Key: key,
		Recheck: func() error {
			current, err := foundingNamespaceControllerKey(op.state)
			clear(current)
			return err
		},
		Close: closeOnce(func() { clear(key); done() }),
	}, nil
}

func foundingNamespaceControllerKey(s *state) (ed25519.PrivateKey, error) {
	if s.Holder != "" {
		return nil, refuse("namespace_key_at_holder", "This organisation's key is kept by its key holder at "+s.Holder+"; this home holds the keys of its teams only.")
	}
	key, err := loadKey(s.ControllerKey)
	if err == nil && did(key) != s.ControllerDID {
		clear(key)
		return nil, refuse("founder_key_changed", "The retained namespace controller key differs from the original; restore that original key.")
	}
	return key, err
}

func foundingFounderKey(s *state) (ed25519.PrivateKey, error) {
	key, err := loadKey(s.FounderKey)
	if err == nil && did(key) != s.FounderDID {
		clear(key)
		return nil, refuse("founder_key_changed", "The retained founder key differs from the original; restore that original key.")
	}
	return key, err
}

// OpenFounderController opens the namespace controller home's founding of
// domain retained, under the founder lock until Close.
func OpenFounderController(home, domain string) (FounderController, error) {
	op, done, err := openFounding(home, domain)
	if err != nil {
		return FounderController{}, err
	}
	s := op.state
	var key ed25519.PrivateKey
	if s.Holder == "" {
		if key, err = foundingNamespaceControllerKey(s); err != nil {
			done()
			return FounderController{}, err
		}
	}
	founder, err := foundingFounderKey(s)
	if err != nil {
		clear(key)
		done()
		return FounderController{}, err
	}
	close := closeOnce(func() { clear(key); clear(founder); done() })
	return FounderController{
		Domain: s.Domain, Registry: s.Registry, DID: s.ControllerDID, Key: key, Holder: op.asker(founder, true),
		FounderID: s.FounderID, FounderDID: s.FounderDID, MemberName: op.memberName(), FounderKey: founder, Chain: s.Chain, Close: close,
	}, nil
}

// LockFounderTeam holds the founder lock of home for teamID, as
// OpenFounderTeamAuthority does, without reading the team key.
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
	if _, name, _ := awid.ParseTeamID(teamID); name != "admin" {
		if err := protected(standinghome.TeamKeyPath(op.home, s.Domain, name), false); err != nil {
			return fail(err)
		}
		key, err := standinghome.LoadTeamKey(op.home, s.Domain, name)
		if err != nil {
			return fail(err)
		}
		close := closeOnce(func() { clear(key); done() })
		return FounderTeamAuthority{TeamID: teamID, Domain: s.Domain, Registry: s.Registry, Key: key, Close: close}, nil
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
	close := closeOnce(func() { clear(key); done() })
	return FounderTeamAuthority{TeamID: teamID, Domain: s.Domain, Registry: s.Registry, Key: key, Close: close}, nil
}

// openFounderTeam takes home's founder lock and reads its founding, which
// must be completed and must hold teamID's key: its admin team's, or one the
// home created. The caller releases the lock with done.
func openFounderTeam(home, teamID string) (*operation, func(), error) {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return nil, nil, refuse("founder_team_mismatch", "Name the team as NAME:DOMAIN, in the founding's domain.")
	}
	op, done, err := openFounding(home, domain)
	if err != nil {
		return nil, nil, err
	}
	s := op.state
	if name != "admin" {
		held, err := standinghome.TeamKeyExists(op.home, s.Domain, name)
		if err == nil && !held {
			err = refuse("founder_team_mismatch", "This founder home holds no key for team "+teamID+": it authorises its admin team and the teams it created.")
		}
		if err != nil {
			done()
			return nil, nil, err
		}
		return op, done, nil
	}
	if teamID != "admin:"+s.Domain || s.AdminCertificate == nil || s.AdminCertificate.Team != teamID || s.AdminCertificate.TeamDIDKey != s.AdminDID {
		done()
		return nil, nil, refuse("founder_team_mismatch", "The requested team differs from the retained founding's admin team; no other authority was opened.")
	}
	return op, done, nil
}

// openFounding takes home's founder lock and reads its completed founding
// of domain. The caller releases the lock with done.
func openFounding(home, domain string) (*operation, func(), error) {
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
	if !op.state.Completed {
		done()
		return nil, nil, refuse("founder_incomplete", "Finish the original founding and its current verification before using its keys.")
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
