package founderauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	registryselection "github.com/awebai/aw/aweb/internal/registrysel"
)

// Organisation is one organisation the signed-in person is in at the
// service, made by them or joined, on the site or from any machine. It is
// the service's word for where to look: what a command acts on it reads at
// the organisation's registry itself.
type Organisation struct {
	// Name is the name `aweb org create` takes for it, and empty for one the
	// service did not make (organisationSlugOf).
	Name     string `json:"-"`
	Domain   string `json:"domain"`
	Registry string `json:"registry_origin"`
	// PersonID is the person's ID in the organisation, and Custody who holds
	// its key: CustodyService or "self".
	PersonID    string   `json:"person_id"`
	Custody     string   `json:"custody"`
	AdminTeamID string   `json:"admin_team_id"`
	Teams       []string `json:"teams"`
}

// organisationSlugOf is the name of the organisation at domain that a service
// issuing under issuerDomain made: the domain's one label under it. It is
// empty for every other domain. Both domains are canonical.
func organisationSlugOf(domain, issuerDomain string) string {
	label, under := strings.CutSuffix(domain, "."+issuerDomain)
	if !under || !organisationSlug.MatchString(label) {
		return ""
	}
	return label
}

// MadeAtService reports whether domain is an organisation that the service
// of selection's sign-in made: one under the domain that service makes them
// under. The service holds the keys of such an organisation's teams. It says
// nothing of an organisation of a service the person does not sign in at.
func MadeAtService(selection personlocal.Selection, domain string) bool {
	if selection.Kind != "hosted" {
		return false
	}
	s, err := readState(selection.Home)
	return err == nil && organisationSlugOf(awconfig.NormalizeDomain(domain), s.IssuerDomain) != ""
}

// Organisations reads the organisations the signed-in person is in, from
// the session's own read (GET …/organizations, agreed with the service). An
// entry the answer cannot mean is refused whole, and nothing of it is used:
// a domain or team id that is not canonical, a team of another domain, an
// admin team that is not the domain's, an unknown custody, or the same
// domain twice. The list is sorted by domain.
func (p *Profile) Organisations(ctx context.Context) ([]Organisation, error) {
	path, err := p.sessionPath("/organizations")
	if err != nil {
		return nil, err
	}
	var answer struct {
		Organisations []Organisation `json:"organizations"`
	}
	// A request names the ID only when this sign-in's key is that ID's
	// registered key: the service holds a held person's key, and an account
	// with no ID has none to name.
	withID := p.Held() == nil && p.state.ID != "" && p.state.Registered
	if err := p.do(ctx, http.MethodGet, path, nil, withID, &answer); err != nil {
		return nil, err
	}
	conflict := refusal("organisations_answer_invalid", "The service's list of your organizations could not be read; nothing was changed. Run the same command again. If it says this again, tell whoever runs the service.")
	seen := map[string]bool{}
	for i, o := range answer.Organisations {
		answer.Organisations[i].Name = organisationSlugOf(o.Domain, p.state.IssuerDomain)
		if o.Domain == "" || awconfig.NormalizeDomain(o.Domain) != o.Domain || seen[o.Domain] {
			return nil, conflict
		}
		seen[o.Domain] = true
		if o.Registry == "" || o.PersonID == "" || (o.Custody != CustodyService && o.Custody != "self") {
			return nil, conflict
		}
		if o.AdminTeamID != awid.BuildTeamID(o.Domain, "admin") {
			return nil, conflict
		}
		for _, team := range o.Teams {
			domain, name, err := awid.ParseTeamID(team)
			if err != nil || domain != o.Domain || awid.BuildTeamID(domain, name) != team {
				return nil, conflict
			}
		}
	}
	slices.SortFunc(answer.Organisations, func(a, b Organisation) int { return strings.Compare(a.Domain, b.Domain) })
	return answer.Organisations, nil
}

// StartedHere reports whether this sign-in has instructed the service to make
// domain's organisation: CreateOrganisation resumes that one. A creation that
// stopped before it asked, or that the service refused, made nothing.
func (p *Profile) StartedHere(domain string) (bool, error) {
	raw, err := p.organisationStore(domain).ReadBounded(65536)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var original organisationOriginal
	if err := json.Unmarshal(raw, &original); err != nil {
		return false, err
	}
	return original.InstructionStarted || original.Accepted, nil
}

// ConnectOrganisation gives o, an organisation the person already has at
// the service, its directory on this computer: the aweb-org.yaml `aweb org
// create` writes, once the person's membership of each of its teams is
// proved current at its own registry (CurrentMembership). The service's
// list only says where to look. A person whose key is on this computer has
// those certificates installed in their record, as CreateOrganisation
// installs its creator's. One whose key the service holds keeps nothing
// here, where nothing can sign as them. An aweb-org.yaml with other
// content is the person's and is never overwritten.
func (p *Profile) ConnectOrganisation(ctx context.Context, o Organisation, directory string) (orgcreate.Result, error) {
	slug := o.Name
	result := orgcreate.Result{Status: "pending", Name: slug, Domain: o.Domain, AdminTeamID: o.AdminTeamID, FounderID: o.PersonID, Registry: o.Registry, CreationGrade: "unproved"}
	if slug == "" {
		return result, refusal("organisation_domain_unsupported", o.Domain+" is not an organization of "+p.state.IssuerDomain+", so this sign-in cannot give it a directory.")
	}
	if len(o.Teams) == 0 {
		return result, refusal("no_team_membership", "You are in no team of "+o.Domain+" yet, so no agent of yours can start there. Ask one of its admins to add you to a team.")
	}
	held := p.Held()
	if held == nil {
		if err := p.requireOwnedKey(); err != nil {
			return result, err
		}
	}
	// The person the list names is the one signed in, in the custody it says.
	if (held != nil) != (o.Custody == CustodyService) || (held != nil && held.ID != o.PersonID) || (held == nil && p.ID() != o.PersonID) {
		return result, refusal("organisation_person_mismatch", "The service lists "+o.Domain+" for another person than the one signed in here, or says that person's key is kept elsewhere; nothing was written.")
	}
	if directory == "" {
		var err error
		if directory, err = os.Getwd(); err != nil {
			return result, err
		}
	}
	main := slices.Contains(o.Teams, awid.BuildTeamID(o.Domain, orgcreate.MainTeam))
	definition := orgcreate.Definition(slug, o.Domain, main)
	if !main {
		// The file names a team the person is in, as a hosted join's does.
		for _, team := range o.Teams {
			if _, name, _ := awid.ParseTeamID(team); name != "admin" {
				definition = orgcreate.TeamDefinition(slug, o.Domain, name)
				break
			}
		}
	}
	definitionPath := filepath.Join(directory, "aweb-org.yaml")
	if _, err := checkDefinition(definitionPath, definition); err != nil {
		return result, err
	}

	certificates := make([]*awid.TeamCertificate, 0, len(o.Teams))
	for _, team := range o.Teams {
		certificate, _, err := p.CurrentMembership(ctx, o.Registry, team)
		if err != nil {
			return result, err
		}
		certificates = append(certificates, certificate)
	}
	if held == nil {
		// The team the person acts in when they name none is their first
		// that is not admin, as after a creation.
		active := ""
		for _, certificate := range certificates {
			if _, name, _ := awid.ParseTeamID(certificate.Team); name != "admin" {
				active = certificate.Team
				break
			}
		}
		for _, certificate := range certificates {
			if err := personlocal.InstallMembership(p.ID(), p.state.Domain, p.Key(), p.state.Registry, o.Registry, certificate.Team, p.state.Chain, certificate, certificate.Team == active); err != nil {
				return result, err
			}
		}
	}
	if exists, err := checkDefinition(definitionPath, definition); err != nil {
		return result, err
	} else if !exists {
		if err := atomicfile.WriteExclusive(definitionPath, definition, 0644); err != nil {
			return result, err
		}
	}
	if err := p.keepDirectory(o.Domain, directory); err != nil {
		return result, err
	}
	result.Directory = directory
	result.Status, result.Code, result.Message = "created", "organisation_ready", "The organisation and your current membership of its teams are verified at its registry."
	if main {
		result.MainTeamID = awid.BuildTeamID(o.Domain, orgcreate.MainTeam)
	}
	return result, nil
}

// CurrentMembership is the signed-in person's certificate of teamID, and the
// bytes it is served in, once it is proved current at pin, the team's
// registry. The team's domain must name pin; its namespace must be under the
// controller its DNS establishes, as for a creation (checkOrganisation),
// never one the service names; the team's key must be the one that
// controller last signed for it; and the certificate must be the person's,
// under that key, registered and not revoked. A person whose key is on this
// computer reads the certificate at the registry as the member they are. One
// whose key the service holds is given it by the service (HeldMembership),
// which is believed for nothing: the same checks decide.
func (p *Profile) CurrentMembership(ctx context.Context, pin, teamID string) (*awid.TeamCertificate, string, error) {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil || awid.BuildTeamID(domain, name) != teamID {
		return nil, "", refusal("team_id_invalid", "The team must be named by its canonical ID, name:domain.")
	}
	person := p.ID()
	held := p.Held()
	if held != nil {
		person = held.ID
	} else if err := p.requireOwnedKey(); err != nil {
		return nil, "", err
	}
	authority, err := registryselection.CheckPin(ctx, p.options.Resolver, domain, pin)
	if err != nil {
		return nil, "", err
	}
	c := p.options.RegistryClient
	if c == nil {
		c = awid.NewAWIDRegistryClient(nil, p.options.Resolver)
	}
	if err := c.TrustRegistryOrigin(pin); err != nil {
		return nil, "", err
	}
	teamKey, err := c.CurrentTeamKey(ctx, pin, domain, name, authority)
	var unproved *awid.TeamKeyUnprovedError
	if errors.As(err, &unproved) {
		return nil, "", refusal("team_key_unproved", "The key of "+teamID+" is not one its organization signed for it; nothing was changed.")
	}
	if err != nil {
		return nil, "", err
	}
	var certificate *awid.TeamCertificate
	var served string
	if held != nil {
		certificate, served, err = p.HeldMembership(ctx, teamID)
	} else {
		certificate, served, err = p.ownCertificate(ctx, c, pin, domain, name)
	}
	if err != nil {
		return nil, "", err
	}
	if certificate.Team != teamID || certificate.TeamDIDKey != teamKey || certificate.MemberDIDAW != person {
		return nil, "", refusal("membership_not_current", "Your certificate of "+teamID+" is not under the team's current key; ask one of its admins for a current one.")
	}
	if err := c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: pin, Certificate: certificate}); err != nil {
		return nil, "", err
	}
	return certificate, served, nil
}

// ownCertificate is the certificate of domain's team name that the registry
// at pin holds for the person signed in, read as that member with their own
// key, and the bytes the registry served it in.
func (p *Profile) ownCertificate(ctx context.Context, c *awid.RegistryClient, pin, domain, name string) (*awid.TeamCertificate, string, error) {
	team := awid.BuildTeamID(domain, name)
	roster, err := c.ListCertificates(ctx, pin, domain, name, true, p.key)
	if err != nil {
		return nil, "", err
	}
	held := p.ownCertificateIDs(roster, team)
	if len(held) > 1 {
		return nil, "", refusal("membership_ambiguous", "The registry holds several current certificates of yours for "+team+"; ask one of its admins which one stands.")
	}
	if len(held) == 0 {
		return nil, "", refusal("membership_not_current", "The registry holds no current certificate of yours for "+team+"; nothing was changed.")
	}
	return c.FetchTeamCertificateHeaderWithSigner(ctx, pin, domain, name, held[0], p.Key(), func(payload []byte, _ string) (string, []byte, error) {
		return awid.KeySigner(p.key)(payload)
	})
}
