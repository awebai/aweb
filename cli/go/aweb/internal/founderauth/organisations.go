package founderauth

import (
	"context"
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
	Domain   string `json:"domain"`
	Registry string `json:"registry_origin"`
	// PersonID is the person's ID in the organisation, and Custody who holds
	// its key: CustodyService or "self".
	PersonID    string   `json:"person_id"`
	Custody     string   `json:"custody"`
	AdminTeamID string   `json:"admin_team_id"`
	Teams       []string `json:"teams"`
}

// Slug is the name `aweb org create` takes for the organisation: its
// domain's one label under the service's domain, or nothing for any other
// domain.
func (o Organisation) Slug(issuerDomain string) string {
	label, under := strings.CutSuffix(o.Domain, "."+issuerDomain)
	if !under || !organisationSlug.MatchString(label) {
		return ""
	}
	return label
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
	conflict := refusal("organisations_answer_invalid", "The service's list of your organizations could not be read; nothing was changed. Run the same command again, and tell the service's operator if it says this again.")
	seen := map[string]bool{}
	for _, o := range answer.Organisations {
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

// StartedHere reports whether this sign-in keeps the instruction that made
// domain's organisation: CreateOrganisation resumes that one.
func (p *Profile) StartedHere(domain string) (bool, error) {
	path, err := p.organisationStore(domain).Path()
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return true, nil
}

// ConnectOrganisation gives o, an organisation the person already has at
// the service, its directory on this computer: the aweb-org.yaml `aweb org
// create` writes, once o is read at its own registry. The service's list
// only says where to look. Here the organisation's domain must name the
// registry, its namespace must be under the controller its DNS establishes,
// each team the person is in must hold a key that controller signed for it,
// and the person's certificate of each team must be registered and current
// under that key. A person whose key is on this computer reads their
// certificates there themselves, and they are installed in their record, as
// CreateOrganisation installs its creator's. One whose key the service
// holds is given them by the service, checked the same way, and keeps
// nothing here, where nothing can sign as them. An aweb-org.yaml with other
// content is the person's and is never overwritten.
func (p *Profile) ConnectOrganisation(ctx context.Context, o Organisation, directory string) (orgcreate.Result, error) {
	slug := o.Slug(p.state.IssuerDomain)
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
		return result, refusal("organisation_person_mismatch", "The service lists "+o.Domain+" for another person or custody than the one signed in here; nothing was written.")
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

	authority, err := registryselection.CheckPin(ctx, p.options.Resolver, o.Domain, o.Registry)
	if err != nil {
		return result, err
	}
	c := p.options.RegistryClient
	if c == nil {
		c = awid.NewAWIDRegistryClient(nil, p.options.Resolver)
	}
	if err := c.TrustRegistryOrigin(o.Registry); err != nil {
		return result, err
	}
	namespace, _, err := c.GetNamespaceAt(ctx, o.Registry, o.Domain)
	if err != nil {
		return result, err
	}
	// The controller is the one the domain's DNS establishes, as for a
	// creation (checkOrganisation), never one the service names.
	controller, err := awid.IDNamespaceControllerOf(o.Domain, authority, namespace)
	if err != nil {
		return result, err
	}
	certificates := make([]*awid.TeamCertificate, 0, len(o.Teams))
	for _, team := range o.Teams {
		_, name, _ := awid.ParseTeamID(team)
		// The team's key is the one its controller last signed for it.
		act, err := c.GetTeamKeyAct(ctx, o.Registry, o.Domain, name)
		if err != nil {
			return result, err
		}
		signed, err := awid.VerifyTeamKeyAct(*act, o.Domain, name, act.TeamDIDKey)
		if err != nil {
			return result, err
		}
		if act.TeamID != team || signed.SignerDIDKey != controller {
			return result, refusal("team_key_unproved", "The key of "+team+" is not one its organization's controller signed for it; nothing was written.")
		}
		var certificate *awid.TeamCertificate
		if held != nil {
			certificate, _, err = p.HeldMembership(ctx, team)
		} else {
			certificate, err = p.ownCertificate(ctx, c, o, name)
		}
		if err != nil {
			return result, err
		}
		if certificate.Team != team || certificate.TeamDIDKey != act.TeamDIDKey || certificate.MemberDIDAW != o.PersonID {
			return result, refusal("membership_not_current", "Your certificate of "+team+" is not under the team's current key; ask one of its admins for a current one.")
		}
		if err := c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: o.Registry, Certificate: certificate}); err != nil {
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
			if err := personlocal.InstallMembership(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, o.Registry, certificate.Team, p.state.Chain, certificate, certificate.Team == active); err != nil {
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
	result.Status, result.Code, result.Message = "created", "organisation_ready", "The organisation and your current membership of its teams are verified at its registry."
	if main {
		result.MainTeamID = awid.BuildTeamID(o.Domain, orgcreate.MainTeam)
	}
	return result, nil
}

// ownCertificate is the certificate of o's team name that the registry
// holds for the person signed in, read as that member with their own key.
func (p *Profile) ownCertificate(ctx context.Context, c *awid.RegistryClient, o Organisation, name string) (*awid.TeamCertificate, error) {
	team := awid.BuildTeamID(o.Domain, name)
	roster, err := c.ListCertificates(ctx, o.Registry, o.Domain, name, true, p.key)
	if err != nil {
		return nil, err
	}
	id := ""
	for _, row := range roster {
		if row.TeamID == team && row.MemberDIDAW == p.ID() && row.MemberDIDKey == p.Key() {
			if id != "" {
				return nil, refusal("membership_ambiguous", "The registry holds several current certificates of yours for "+team+"; ask one of its admins which one stands.")
			}
			id = row.CertificateID
		}
	}
	if id == "" {
		return nil, refusal("membership_not_current", "The registry holds no current certificate of yours for "+team+"; nothing was written.")
	}
	return c.FetchTeamCertificate(ctx, o.Registry, o.Domain, name, id, p.key)
}
