package orgcreate

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os/user"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/registryoperations"
)

const (
	// MainTeam is the ordinary team every organisation starts with: its
	// founder is in it, and agents and invited people start there.
	MainTeam = "main"
	// FirstSoul is the soul that ships with aweb, which the first team offers.
	FirstSoul = "aweb-agent"
	// defaultMemberName is the name of a founder whose own is not known.
	defaultMemberName = "founder"
)

// firstTeams are the names of the teams an organisation starts with.
func firstTeams(main bool) []string {
	if main {
		return []string{"admin", MainTeam}
	}
	return []string{"admin"}
}

// foundedTeam is one team a founding makes, with the founder's certificate
// of it. key is its key's place in operation.keys.
type foundedTeam struct {
	name, id, did string
	certificate   *awid.TeamCertificate
	key           int
}

// teams are the founding's teams, in the order they are made.
func (op *operation) teams() []foundedTeam {
	teams := []foundedTeam{op.adminTeam()}
	if s := op.state; s.MainDID != "" {
		teams = append(teams, foundedTeam{name: MainTeam, id: awid.BuildTeamID(s.Domain, MainTeam), did: s.MainDID, certificate: s.MainCertificate, key: 3})
	}
	return teams
}

func (op *operation) adminTeam() foundedTeam {
	s := op.state
	return foundedTeam{name: "admin", id: "admin:" + s.Domain, did: s.AdminDID, certificate: s.AdminCertificate, key: 2}
}

func (op *operation) mainTeamID() string {
	if op.state.MainDID == "" {
		return ""
	}
	return awid.BuildTeamID(op.state.Domain, MainTeam)
}

// memberName is the founder's name in the founding's teams.
func (op *operation) memberName() string {
	if op.state.MainDID == "" {
		return defaultMemberName
	}
	return op.state.MemberName
}

// mainKey is the first team's key, kept in the founder home where the keys
// of the teams it creates are. An interrupted setup's is used again.
func (op *operation) mainKey() (ed25519.PrivateKey, error) {
	domain := op.options.Domain
	held, err := standinghome.TeamKeyExists(op.home, domain, MainTeam)
	if err != nil {
		return nil, err
	}
	if held {
		if err := protected(standinghome.TeamKeyPath(op.home, domain, MainTeam), false); err != nil {
			return nil, err
		}
		return standinghome.LoadTeamKey(op.home, domain, MainTeam)
	}
	_, key, err := awid.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	if err := standinghome.CreateTeamKey(op.home, domain, MainTeam, key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// establish makes team and admits the founder to it, or finishes making it:
// what the registry already holds must be this founding's own.
func (op *operation) establish(ctx context.Context, c *awid.RegistryClient, authority awid.DomainAuthority, team foundedTeam, keys []ed25519.PrivateKey) error {
	s := op.state
	act, err := c.GetTeamKeyAct(ctx, s.Registry, s.Domain, team.name)
	if absent(err) {
		display := s.Name
		if team.name == "admin" {
			display += " administrators"
		}
		if _, err := registryoperations.CreateTeam(ctx, op.options.Resolver, s.Registry, s.Domain, team.name, display, team.did, keys[0]); err != nil {
			return fmt.Errorf("create initial %s team: %w", team.name, err)
		}
		// Only this founding holds the new team's key: nobody is in it yet.
		return c.RegisterCertificate(ctx, s.Registry, s.Domain, team.name, team.certificate, keys[team.key])
	} else if err != nil {
		return err
	} else if err := op.teamAct(authority, team, act); err != nil {
		return err
	}
	registered, err := c.GetTeamCertificateStatus(ctx, s.Registry, s.Domain, team.name, team.certificate.CertificateID)
	if err != nil && !absent(err) {
		return err
	}
	if absent(err) {
		registered = nil
	}
	var roster []awid.RegistryCertificate
	if registered == nil {
		// Only an absent original needs the competing-first-founder ceiling.
		// A live original is verified below; ordinary later members are allowed.
		if roster, err = c.ListCertificates(ctx, s.Registry, s.Domain, team.name, true, keys[team.key]); err != nil {
			return err
		}
	}
	if err := op.checkAdmission(team, registered, roster); err != nil {
		return err
	}
	if registered != nil {
		return nil
	}
	return c.RegisterCertificate(ctx, s.Registry, s.Domain, team.name, team.certificate, keys[team.key])
}

var notInAMemberName = regexp.MustCompile(`[^a-z0-9_-]+`)

// MemberName is person's name as a team member's: what they are called
// already, such as the part of their address before the @, in the letters a
// member's name may hold. A name with none of them is "founder".
func MemberName(person string) string {
	if name, ok := PersonName(person); ok {
		return name
	}
	return defaultMemberName
}

// PersonName is MemberName where person's name has a letter a member's name
// may hold.
func PersonName(person string) (string, bool) {
	name := notInAMemberName.ReplaceAllString(strings.ToLower(strings.TrimSpace(person)), "-")
	name = strings.Trim(name, "-_")
	if len(name) > 64 {
		name = name[:64]
	}
	return agentinvitation.GlobalName(name)
}

// accountMemberName is the name of the person whose account on this machine
// runs the founding; root's is nobody's own.
func accountMemberName() string {
	account, err := user.Current()
	if err != nil || account.Uid == "0" {
		return defaultMemberName
	}
	name := account.Username
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	return MemberName(name)
}
