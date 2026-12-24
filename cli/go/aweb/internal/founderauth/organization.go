package founderauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryselection"
)

var organisationSlug = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Service coordinates select the expected public objects. They never stand in
// for the independent current registry/namespace/member checks below.
type organisationCoordinates struct {
	Domain    string `json:"domain"`
	State     string `json:"state"`
	Registry  string `json:"registry_origin"`
	Namespace *struct {
		Controller string `json:"controller_did"`
		Epoch      int    `json:"epoch"`
	} `json:"namespace"`
	AdminTeam  *string `json:"admin_team_id"`
	MainTeam   *string `json:"main_team"`
	FirstAdmin struct {
		ID string `json:"did_aw"`
	} `json:"first_admin"`
	WaitingOn *string `json:"waiting_on"`
}

type organisationOriginal struct {
	Version            int    `json:"v"`
	Domain             string `json:"domain"`
	CreatorID          string `json:"creator_id"`
	CreatorKey         string `json:"creator_key"`
	Registry           string `json:"registry_origin"`
	Accepted           bool   `json:"accepted"`
	InstructionStarted bool   `json:"instruction_started"`
	ProofRequested     bool   `json:"proof_requested"`
	// MemberName is the creator's name in the organisation's teams, as the
	// instruction gave it: every retry gives the same one. An original
	// instructed without a name makes no first team.
	MemberName      string                `json:"member_name,omitempty"`
	MainCertificate *awid.TeamCertificate `json:"main_certificate,omitempty"`
	Certificate     *awid.TeamCertificate `json:"admin_certificate,omitempty"`
	Record          json.RawMessage       `json:"organisation_record,omitempty"`
}

func (p *Profile) organisationStore(domain string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: p.store.Home, Name: "organisation-" + domain + ".json"}
}
func (p *Profile) loadOrganisation(domain string) (*organisationOriginal, error) {
	store := p.organisationStore(domain)
	path, err := store.Path()
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		if err := orgcreate.CheckProtectedPath(path, false); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw, err := store.ReadBounded(65536)
	if errors.Is(err, os.ErrNotExist) {
		original := &organisationOriginal{Version: 1, Domain: domain, CreatorID: p.ID(), CreatorKey: p.Key(), Registry: p.state.Registry}
		return original, p.saveOrganisation(original)
	}
	if err != nil {
		return nil, err
	}
	if _, err := awid.DecodeJSONObject(raw); err != nil {
		return nil, err
	}
	var original organisationOriginal
	if err := json.Unmarshal(raw, &original); err != nil {
		return nil, err
	}
	if original.Version != 1 || original.Domain != domain || original.CreatorID != p.ID() || original.CreatorKey != p.Key() || original.Registry != p.state.Registry {
		return nil, refusal("organisation_original_conflict", "This retained organisation belongs to another creator or registry. Restore its original account and protected home.")
	}
	return &original, nil
}
func (p *Profile) saveOrganisation(original *organisationOriginal) error {
	raw, err := json.Marshal(original)
	if err != nil {
		return err
	}
	return p.organisationStore(original.Domain).Write(raw)
}

func (p *Profile) creationProof(original *organisationOriginal, requested bool) error {
	if requested && !original.ProofRequested {
		if original.InstructionStarted || original.Accepted || original.Certificate != nil || len(original.Record) > 0 {
			return refusal("creation_proof_too_late", "This original organisation was already instructed without creation proof; evidence cannot be backdated.")
		}
		original.ProofRequested = true
		if err := p.saveOrganisation(original); err != nil {
			return err
		}
	}
	if original.ProofRequested {
		return refusal("proof_unavailable", "The hosted route supplies no independent creation-time human evidence. The retained proof request remains pending; no organisation instruction was sent and omitting the flag cannot downgrade it.")
	}
	return nil
}

func (p *Profile) checkCoordinates(c organisationCoordinates, domain string) error {
	if c.Domain != domain || !awid.SameRegistryOrigin(c.Registry, p.state.Registry) || c.FirstAdmin.ID != p.ID() {
		return refusal("organisation_coordinates_conflict", "The service returned another organisation, registry or first admin. Keep the original account and creation state.")
	}
	if c.State != "creating" && c.State != "active" && c.State != "frozen" {
		return refusal("organisation_state_invalid", "The service returned an unknown organisation state; keep the original request and ask its operator to check it.")
	}
	if c.AdminTeam != nil && *c.AdminTeam != "admin:"+domain {
		return refusal("organisation_coordinates_conflict", "The service named another admin team; no completion was reported.")
	}
	if c.MainTeam != nil && *c.MainTeam != awid.BuildTeamID(domain, orgcreate.MainTeam) {
		return refusal("organisation_coordinates_conflict", "The service named another first team; no completion was reported.")
	}
	if c.State == "active" && (c.Namespace == nil || c.Namespace.Epoch < 1 || c.Namespace.Controller == "" || c.AdminTeam == nil) {
		return refusal("organisation_coordinates_incomplete", "The active answer lacks namespace and admin coordinates; retain the original request and ask its operator to recover them.")
	}
	return nil
}

func canonicalEqual(a, b any) bool {
	x, e := awid.CanonicalJSONValue(a)
	y, f := awid.CanonicalJSONValue(b)
	return e == nil && f == nil && x == y
}

func (p *Profile) checkCreatorCertificate(certificate *awid.TeamCertificate, team, teamKey, name string) error {
	if certificate == nil || certificate.Team != team || certificate.TeamDIDKey != teamKey || certificate.MemberDIDAW != p.ID() || certificate.MemberDIDKey != p.Key() || certificate.IdentityScope != "global" || certificate.Alias != name {
		return refusal("admin_membership_conflict", "The creator's certificate of "+team+" names another team, key, person or name; it was not replaced.")
	}
	return nil
}

// organisationEvidence is what the registry says of an organisation: all that
// checkOrganisation decides on, read once.
type organisationEvidence struct {
	authority awid.DomainAuthority
	status    *awid.IDChainEvidence
	namespace *awid.RegistryNamespace
	// teams are the organisation's teams, the admin team first.
	teams []teamEvidence
}

// teamEvidence is what the registry says of one of them: its creation, and
// the creator's certificate of it.
type teamEvidence struct {
	name, id    string
	act         *awid.TeamKeyActRecord
	certificate *awid.TeamCertificate
}

// retained is original's certificate of the team name, nil before it is
// verified.
func (original *organisationOriginal) retained(name string) *awid.TeamCertificate {
	if name == orgcreate.MainTeam {
		return original.MainCertificate
	}
	return original.Certificate
}

// readOrganisation reads the evidence of original's organisation at its
// pinned registry, which the domain's _awid record must allow: the admin team
// and, with main, the first team. The creator's certificate of each is the
// retained one's, or else theirs on that team's roster; it is returned only
// while the registry says it is current.
func (p *Profile) readOrganisation(ctx context.Context, original *organisationOriginal, main bool) (organisationEvidence, error) {
	var read organisationEvidence
	domain, pin := original.Domain, original.Registry
	var err error
	if read.authority, err = registryselection.CheckPin(ctx, p.options.Resolver, domain, pin); err != nil {
		return read, err
	}
	c := p.options.RegistryClient
	if c == nil {
		c = awid.NewAWIDRegistryClient(nil, p.options.Resolver)
	}
	if err := c.TrustRegistryOrigin(pin); err != nil {
		return read, err
	}
	if read.namespace, _, err = c.GetNamespaceAt(ctx, pin, domain); err != nil {
		return read, err
	}
	status := awid.NewIDStatusClient(c, p.options.Resolver)
	status.Authority = func(ctx context.Context, d string) (awid.DomainAuthority, error) {
		if d != domain {
			return awid.DomainAuthority{}, fmt.Errorf("unexpected organisation namespace")
		}
		return read.authority, nil
	}
	status.Route = func(context.Context, string) (string, error) { return pin, nil }
	read.status = status.NamespaceEvidence(ctx, domain)
	names := []string{"admin"}
	if main {
		names = append(names, orgcreate.MainTeam)
	}
	for _, name := range names {
		team, err := p.readTeam(ctx, c, original, name)
		if err != nil {
			return read, err
		}
		read.teams = append(read.teams, team)
	}
	return read, nil
}

// readTeam reads the evidence of original's team name at its pinned registry.
func (p *Profile) readTeam(ctx context.Context, c *awid.RegistryClient, original *organisationOriginal, name string) (teamEvidence, error) {
	domain, pin, retained := original.Domain, original.Registry, original.retained(name)
	read := teamEvidence{name: name, id: awid.BuildTeamID(domain, name)}
	var err error
	if read.act, err = c.GetTeamKeyAct(ctx, pin, domain, name); err != nil {
		return read, err
	}
	var certID string
	if retained != nil {
		certID = retained.CertificateID
	} else {
		roster, err := c.ListCertificates(ctx, pin, domain, name, true, p.key)
		if err != nil {
			return read, err
		}
		if certID, err = p.creatorCertificateID(roster, read.id); err != nil {
			return read, err
		}
	}
	// The fetch checks the certificate's current status itself.
	read.certificate, err = c.FetchTeamCertificate(ctx, pin, domain, name, certID, p.key)
	if err != nil && retained != nil {
		// Public status distinguishes revocation/key loss from a private-read
		// refusal after this member has lost access to the team's roster.
		if current := c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: pin, Certificate: retained}); current != nil {
			return read, current
		}
	}
	return read, err
}

// creatorCertificateID is the one certificate team's roster holds for the
// creator.
func (p *Profile) creatorCertificateID(roster []awid.RegistryCertificate, team string) (string, error) {
	held := p.ownCertificateIDs(roster, team)
	if len(held) > 1 {
		return "", refusal("admin_certificate_ambiguous", "Several certificates of the creator were returned for "+team+"; retain the original and ask the operator for its exact certificate.")
	}
	if len(held) == 0 {
		return "", refusal("admin_membership_not_current", "The original creator has no current certificate of "+team+". No certificate was reissued.")
	}
	return held[0], nil
}

// ownCertificateIDs is the certificates team's roster holds for the person
// signed in, under their current key.
func (p *Profile) ownCertificateIDs(roster []awid.RegistryCertificate, team string) []string {
	var held []string
	for _, row := range roster {
		if row.TeamID == team && row.MemberDIDAW == p.ID() && row.MemberDIDKey == p.Key() && row.IdentityScope == "global" {
			held = append(held, row.CertificateID)
		}
	}
	return held
}

// checkOrganisation is the organisation's signed record, once read's evidence
// shows it is the one original asked for, active under the controller the
// service named, with the creator as its first admin.
func (p *Profile) checkOrganisation(coordinates organisationCoordinates, original *organisationOriginal, read organisationEvidence) (map[string]any, error) {
	domain, pin := original.Domain, original.Registry
	controller, err := awid.IDNamespaceControllerOf(domain, read.authority, read.namespace)
	if err != nil {
		return nil, err
	}
	epoch, err := awid.CurrentNamespaceEpoch(read.status, domain)
	if err != nil {
		return nil, err
	}
	if controller != coordinates.Namespace.Controller || epoch.DIDKey != controller || epoch.Sequence != coordinates.Namespace.Epoch {
		return nil, refusal("organisation_authority_changed", "The current namespace controller or epoch differs from the creation coordinates. Preserve the original; no takeover or re-pinning was attempted.")
	}
	if read.namespace.Domain != domain || read.namespace.ControllerDID != controller || len(read.namespace.OrganisationRecord) == 0 {
		return nil, refusal("organisation_record_missing", "The current namespace does not publish this organisation under its selected controller; no success was reported.")
	}
	record, err := awid.DecodeOrganisationRecord(read.namespace.OrganisationRecord)
	if err != nil {
		return nil, err
	}
	if err := awid.VerifyOrganisationRecord(record, domain, pin, controller); err != nil {
		return nil, err
	}
	if len(original.Record) > 0 {
		retained, err := awid.DecodeOrganisationRecord(original.Record)
		if err != nil {
			return nil, err
		}
		if !canonicalEqual(record, retained) {
			return nil, refusal("organisation_record_conflict", "The signed organisation record differs from this original; it was not replaced.")
		}
	} else if !canonicalEqual(record["record"], orgcreate.InitialOrganisationRecord(domain, pin, coordinates.MainTeam != nil)) {
		return nil, refusal("organisation_record_conflict", "The signed organisation is not the one it starts with; no first-admin completion was reported.")
	}
	name, err := creatorName(coordinates, original, read)
	if err != nil {
		return nil, err
	}
	signers := map[string]bool{controller: true, p.Key(): true}
	for _, team := range read.teams {
		signers[team.act.TeamDIDKey] = true
	}
	if len(signers) != 2+len(read.teams) {
		return nil, refusal("signer_roles_conflict", "The namespace, the person and each team must retain distinct signing keys. Preserve the original person and ask the operator to repair its issuer/team custody.")
	}
	for _, team := range read.teams {
		checked, err := awid.VerifyTeamKeyAct(*team.act, domain, team.name, team.act.TeamDIDKey)
		if err != nil {
			return nil, err
		}
		if checked.Operation != "create_team" || checked.SignerDIDKey != controller {
			return nil, refusal("admin_team_conflict", "The creation of "+team.id+" is not authorised by this namespace's original controller; no replacement was attempted.")
		}
		if err := p.checkCreatorCertificate(team.certificate, team.id, team.act.TeamDIDKey, name); err != nil {
			return nil, err
		}
		if retained := original.retained(team.name); retained != nil && !canonicalEqual(team.certificate, retained) {
			return nil, refusal("admin_membership_conflict", "The member-authenticated certificate of "+team.id+" differs from the original; no completion was reported.")
		}
	}
	return record, nil
}

// creatorName is the creator's name in the organisation's teams: the one
// original gave; "creator" where the organisation has no first team; or, for
// one instructed from elsewhere, the one its admin team holds.
func creatorName(coordinates organisationCoordinates, original *organisationOriginal, read organisationEvidence) (string, error) {
	if original.MemberName != "" {
		if coordinates.MainTeam == nil {
			return "", refusal("organisation_coordinates_incomplete", "The active answer names no first team, which this creation asked for; retain the original request and ask its operator to finish it.")
		}
		return original.MemberName, nil
	}
	if coordinates.MainTeam == nil {
		return "creator", nil
	}
	return read.teams[0].certificate.Alias, nil
}

// verifyOrganisation reads and checks the active organisation, and retains
// its record and the creator's certificates.
func (p *Profile) verifyOrganisation(ctx context.Context, coordinates organisationCoordinates, original *organisationOriginal) (map[string]any, error) {
	if err := p.checkCoordinates(coordinates, original.Domain); err != nil {
		return nil, err
	}
	if coordinates.State != "active" {
		return nil, refusal("organisation_not_active", "The organisation is not active; resume the same retained creation after its worker finishes.")
	}
	read, err := p.readOrganisation(ctx, original, coordinates.MainTeam != nil)
	if err != nil {
		return nil, err
	}
	record, err := p.checkOrganisation(coordinates, original, read)
	if err != nil {
		return nil, err
	}
	original.Certificate = read.teams[0].certificate
	if len(read.teams) > 1 {
		original.MainCertificate = read.teams[1].certificate
	}
	if len(original.Record) == 0 {
		original.Record = append(json.RawMessage(nil), read.namespace.OrganisationRecord...)
	}
	if err := p.saveOrganisation(original); err != nil {
		return nil, err
	}
	return record, nil
}

// CreateOrganisation never creates/re-parents a person. The exact currently
// bound original signs the account instruction and its own membership reads.
func (p *Profile) CreateOrganisation(ctx context.Context, slug, directory, memberName string, proveHuman bool) (orgcreate.Result, error) {
	result := orgcreate.Result{Status: "pending", Name: slug, FounderID: p.ID(), FounderKey: p.Key(), FounderChain: p.state.Chain, Registry: p.state.Registry, CreationGrade: "unproved"}
	if err := p.requireOwnedKey(); err != nil {
		return result, err
	}
	if !organisationSlug.MatchString(slug) {
		// The first-run analysis, J12: the name given, and what a name is.
		return result, refusal("slug_invalid", fmt.Sprintf("%q cannot be an organization name. Use lowercase letters, digits and hyphens, such as acme or my-company.", slug))
	}
	domain := slug + "." + p.state.IssuerDomain
	result.Domain, result.AdminTeamID = domain, "admin:"+domain
	if directory == "" {
		var err error
		directory, err = os.Getwd()
		if err != nil {
			return result, err
		}
	}
	if _, err := p.Status(ctx); err != nil {
		return result, err
	}
	original, err := p.loadOrganisation(domain)
	if err != nil {
		return result, err
	}
	err = p.creationProof(original, proveHuman)
	result.ProofRequested = original.ProofRequested
	if err != nil {
		return result, err
	}
	definitionPath := filepath.Join(directory, "aweb-org.yaml")
	if _, err := checkDefinition(definitionPath, orgcreate.Definition(slug, domain, true), orgcreate.Definition(slug, domain, false)); err != nil {
		return result, err
	}
	asked := memberName != ""
	if !asked {
		memberName, _, _ = strings.Cut(p.state.Address, "@")
		memberName = orgcreate.MemberName(memberName)
	} else if name, ok := agentinvitation.GlobalName(memberName); ok {
		memberName = name
	} else {
		return result, refusal("member_name_invalid", "--member-name must start with a letter or digit, and hold only letters, digits, underscores and hyphens.")
	}
	path, err := p.sessionPath("/organizations")
	if err != nil {
		return result, err
	}
	var coordinates organisationCoordinates
	err = p.do(ctx, http.MethodGet, path+"/"+domain, nil, true, &coordinates)
	if isCode(err, "organisation_unknown") && !original.Accepted {
		// The service has nothing of an instruction that gave no name.
		if original.MemberName == "" {
			original.MemberName = memberName
		}
		original.InstructionStarted = true
		if err := p.saveOrganisation(original); err != nil {
			return result, err
		}
		instruction := map[string]any{"slug": slug}
		if original.MemberName != "" {
			instruction["name"] = original.MemberName
		}
		var accepted struct {
			Domain string `json:"domain"`
			State  string `json:"state"`
		}
		if err := p.do(ctx, http.MethodPost, path, instruction, true, &accepted); err != nil {
			return result, err
		}
		if accepted.Domain != domain || accepted.State != "creating" {
			return result, refusal("organisation_coordinates_conflict", "The creation answer changed the selected domain or state; retain the original request.")
		}
		original.Accepted = true
		if err := p.saveOrganisation(original); err != nil {
			return result, err
		}
		return result, &Error{Status: 202, Code: "organisation_pending", Message: beingSetUp(slug)}
	}
	if err != nil {
		return result, err
	}
	if err := p.checkCoordinates(coordinates, domain); err != nil {
		return result, err
	}
	if !original.Accepted {
		original.Accepted = true
		if err := p.saveOrganisation(original); err != nil {
			return result, err
		}
	}
	if coordinates.State == "frozen" {
		return result, refusal("organisation_frozen", "The organisation is frozen. Keep its original keys and ask its operator to resolve the recorded conflict.")
	}
	if coordinates.State == "creating" {
		return result, &Error{Status: 202, Code: "organisation_pending", Message: beingSetUp(slug)}
	}
	main := coordinates.MainTeam != nil
	if _, err := checkDefinition(definitionPath, orgcreate.Definition(slug, domain, main)); err != nil {
		return result, err
	}
	record, err := p.verifyOrganisation(ctx, coordinates, original)
	if err != nil {
		return result, err
	}
	if asked && original.Certificate.Alias != memberName {
		// The first-run analysis, J13.
		return result, refusal("organisation_original_conflict", "You are already in "+slug+" as "+original.Certificate.Alias+". Run the same command without --member-name.")
	}
	memberships := []*awid.TeamCertificate{original.Certificate}
	if main {
		memberships = append(memberships, original.MainCertificate)
	}
	// The first team is the one the creator acts in from now on.
	for _, certificate := range memberships {
		if err := personlocal.InstallMembership(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, original.Registry, certificate.Team, p.state.Chain, certificate, certificate == original.MainCertificate); err != nil {
			return result, err
		}
	}
	if _, err := p.Status(ctx); err != nil {
		return result, err
	}
	definition := orgcreate.Definition(slug, domain, main)
	if exists, err := checkDefinition(definitionPath, definition); err != nil {
		return result, err
	} else if !exists {
		if err := atomicfile.WriteExclusive(definitionPath, definition, 0644); err != nil {
			return result, err
		}
	}
	for _, certificate := range memberships {
		if err := personlocal.CheckInstalledMembership(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, original.Registry, certificate.Team, p.state.Chain, certificate); err != nil {
			return result, err
		}
	}
	result.Status, result.Code, result.Message = "created", "organisation_ready", "Organisation, current original creator and first-admin membership verified at the selected registry."
	result.AdminCertificate, result.Organisation = original.Certificate, record
	if main {
		result.MainTeamID, result.MainCertificate = original.MainCertificate.Team, original.MainCertificate
	}
	return result, nil
}

// checkDefinition reports whether path holds one of definitions, and refuses
// any other content: it is the person's and is never overwritten.
func checkDefinition(path string, definitions ...[]byte) (bool, error) {
	if err := pathpreflight.PreflightFile(path, "organisation definition", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return false, err
	}
	held, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, definition := range definitions {
		if bytes.Equal(held, definition) {
			return true, nil
		}
	}
	return false, refusal("definition_conflict", orgcreate.DefinitionConflict)
}

// beingSetUp is what an organization create says while the service is still
// setting the organization up (the first-run analysis, J11): the same command
// checks again, with nothing chosen anew.
func beingSetUp(slug string) string {
	return slug + " is being set up. This can take a minute. Run the same command again to check."
}

func (p *Profile) WaitOrganisation(ctx context.Context, slug, directory, memberName string, proveHuman bool) (orgcreate.Result, error) {
	for interval := firstPoll; ; {
		result, err := p.CreateOrganisation(ctx, slug, directory, memberName, proveHuman)
		if !isCode(err, "organisation_pending") {
			return result, err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, err
		case <-timer.C:
		}
		interval = nextPoll(interval)
	}
}
