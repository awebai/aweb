package founderauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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
	FirstAdmin struct {
		ID string `json:"did_aw"`
	} `json:"first_admin"`
	WaitingOn *string `json:"waiting_on"`
}

type organisationOriginal struct {
	Version            int                   `json:"v"`
	Domain             string                `json:"domain"`
	CreatorID          string                `json:"creator_id"`
	CreatorKey         string                `json:"creator_key"`
	Registry           string                `json:"registry_origin"`
	Accepted           bool                  `json:"accepted"`
	InstructionStarted bool                  `json:"instruction_started"`
	ProofRequested     bool                  `json:"proof_requested"`
	Certificate        *awid.TeamCertificate `json:"admin_certificate,omitempty"`
	Record             json.RawMessage       `json:"organisation_record,omitempty"`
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

func (p *Profile) checkCreatorCertificate(certificate *awid.TeamCertificate, domain, teamKey string) error {
	if certificate == nil || certificate.Team != "admin:"+domain || certificate.TeamDIDKey != teamKey || certificate.MemberDIDAW != p.ID() || certificate.MemberDIDKey != p.Key() || certificate.IdentityScope != "global" || certificate.Alias != "creator" {
		return refusal("admin_membership_conflict", "The retained first-admin certificate names another team, key or person; it was not replaced.")
	}
	return nil
}

func (p *Profile) verifyOrganisation(ctx context.Context, coordinates organisationCoordinates, original *organisationOriginal) (map[string]any, error) {
	domain, pin := original.Domain, original.Registry
	if err := p.checkCoordinates(coordinates, domain); err != nil {
		return nil, err
	}
	if coordinates.State != "active" {
		return nil, refusal("organisation_not_active", "The organisation is not active; resume the same retained creation after its worker finishes.")
	}
	authority, err := registryselection.CheckPin(ctx, p.options.Resolver, domain, pin)
	if err != nil {
		return nil, err
	}
	c := p.options.RegistryClient
	if c == nil {
		c = awid.NewAWIDRegistryClient(nil, p.options.Resolver)
	}
	if err := c.TrustRegistryOrigin(pin); err != nil {
		return nil, err
	}
	controller, err := c.IDNamespaceController(ctx, domain, pin, authority)
	if err != nil {
		return nil, err
	}
	status := awid.NewIDStatusClient(c, p.options.Resolver)
	status.Authority = func(ctx context.Context, d string) (awid.DomainAuthority, error) {
		if d != domain {
			return awid.DomainAuthority{}, fmt.Errorf("unexpected organisation namespace")
		}
		return registryselection.CheckPin(ctx, p.options.Resolver, d, pin)
	}
	status.Route = func(ctx context.Context, d string) (string, error) {
		if _, err := status.Authority(ctx, d); err != nil {
			return "", err
		}
		return pin, nil
	}
	epoch, err := awid.CurrentNamespaceEpoch(status.NamespaceEvidence(ctx, domain), domain)
	if err != nil {
		return nil, err
	}
	if controller != coordinates.Namespace.Controller || epoch.DIDKey != controller || epoch.Sequence != coordinates.Namespace.Epoch {
		return nil, refusal("organisation_authority_changed", "The current namespace controller or epoch differs from the creation coordinates. Preserve the original; no takeover or re-pinning was attempted.")
	}
	namespace, _, err := c.GetNamespaceAt(ctx, pin, domain)
	if err != nil {
		return nil, err
	}
	if namespace.Domain != domain || namespace.ControllerDID != controller || len(namespace.OrganisationRecord) == 0 {
		return nil, refusal("organisation_record_missing", "The current namespace does not publish this organisation under its selected controller; no success was reported.")
	}
	record, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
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
	} else if !canonicalEqual(record["record"], orgcreate.InitialOrganisationRecord(domain, pin)) {
		return nil, refusal("organisation_record_conflict", "The signed organisation is not the initial admin-only record; no first-admin completion was reported.")
	}
	act, err := c.GetTeamKeyAct(ctx, pin, domain, "admin")
	if err != nil {
		return nil, err
	}
	if controller == p.Key() || act.TeamDIDKey == p.Key() || act.TeamDIDKey == controller {
		return nil, refusal("signer_roles_conflict", "The namespace, person and admin team must retain distinct signing keys. Preserve the original person and ask the operator to repair its issuer/team custody.")
	}
	checked, err := awid.VerifyTeamKeyAct(*act, domain, "admin", act.TeamDIDKey)
	if err != nil {
		return nil, err
	}
	if checked.Operation != "create_team" || checked.SignerDIDKey != controller {
		return nil, refusal("admin_team_conflict", "The admin team's creation act is not authorised by this namespace's original controller; no replacement was attempted.")
	}
	certificate := original.Certificate
	if certificate != nil {
		if err := p.checkCreatorCertificate(certificate, domain, act.TeamDIDKey); err != nil {
			return nil, err
		}
		// Public status distinguishes revocation/key loss from a private-read
		// refusal after this member has lost access to the admin roster.
		if err := c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: pin, Certificate: certificate}); err != nil {
			return nil, err
		}
	}
	if certificate == nil {
		roster, err := c.ListCertificates(ctx, pin, domain, "admin", true, p.key)
		if err != nil {
			return nil, err
		}
		var certID string
		for _, row := range roster {
			if row.TeamID == "admin:"+domain && row.MemberDIDAW == p.ID() && row.MemberDIDKey == p.Key() && row.IdentityScope == "global" && row.Alias == "creator" {
				if certID != "" {
					return nil, refusal("admin_certificate_ambiguous", "Several first-admin certificates were returned; retain the original and ask the operator for its exact certificate.")
				}
				certID = row.CertificateID
			}
		}
		if certID == "" {
			return nil, refusal("admin_membership_not_current", "The original creator has no current first-admin certificate. No certificate was reissued.")
		}
		certificate, err = c.FetchTeamCertificate(ctx, pin, domain, "admin", certID, p.key)
		if err != nil {
			return nil, err
		}
	}
	if err := p.checkCreatorCertificate(certificate, domain, act.TeamDIDKey); err != nil {
		return nil, err
	}
	current, err := c.FetchTeamCertificate(ctx, pin, domain, "admin", certificate.CertificateID, p.key)
	if err != nil {
		return nil, err
	}
	if !canonicalEqual(current, certificate) {
		return nil, refusal("admin_membership_conflict", "The member-authenticated certificate differs from the original; no completion was reported.")
	}
	if err := c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: pin, Certificate: certificate}); err != nil {
		return nil, err
	}
	finalStatus := awid.NewIDStatusClient(c, p.options.Resolver)
	finalStatus.Authority, finalStatus.Route = status.Authority, status.Route
	finalEpoch, err := awid.CurrentNamespaceEpoch(finalStatus.NamespaceEvidence(ctx, domain), domain)
	if err != nil {
		return nil, err
	}
	if finalEpoch != epoch {
		return nil, refusal("organisation_authority_changed", "The organisation's current epoch changed during verification; retain the original and resolve its current authority before retrying.")
	}
	finalAuthority, err := registryselection.CheckPin(ctx, p.options.Resolver, domain, pin)
	if err != nil {
		return nil, err
	}
	if finalAuthority.ControllerDID != authority.ControllerDID || finalAuthority.DNSName != authority.DNSName || finalAuthority.Inherited != authority.Inherited {
		return nil, refusal("organisation_authority_changed", "The organisation's DNS authority changed during verification; preserve the original, without re-pinning.")
	}
	original.Certificate = certificate
	if len(original.Record) == 0 {
		original.Record = append(json.RawMessage(nil), namespace.OrganisationRecord...)
	}
	if err := p.saveOrganisation(original); err != nil {
		return nil, err
	}
	return record, nil
}

// CreateOrganisation never creates/re-parents a person. The exact currently
// bound original signs the account instruction and its own membership reads.
func (p *Profile) CreateOrganisation(ctx context.Context, slug, directory string, proveHuman bool) (orgcreate.Result, error) {
	result := orgcreate.Result{Status: "pending", Name: slug, FounderID: p.ID(), FounderKey: p.Key(), FounderChain: p.state.Chain, Registry: p.state.Registry, CreationGrade: "unproved"}
	if err := p.requireOwnedKey(); err != nil {
		return result, err
	}
	if !organisationSlug.MatchString(slug) {
		return result, refusal("slug_invalid", "NAME must be one lowercase DNS label, with letters, digits and hyphens.")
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
	definitionPath := filepath.Join(directory, "aweb-org.yaml")
	definition := orgcreate.Definition(slug, domain)
	if err := pathpreflight.PreflightFile(definitionPath, "organisation definition", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return result, err
	}
	if old, err := os.ReadFile(definitionPath); err == nil && string(old) != string(definition) {
		return result, refusal("definition_conflict", "aweb-org.yaml holds another definition. Keep it and choose a fresh target directory.")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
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
	path, err := p.sessionPath("/organizations")
	if err != nil {
		return result, err
	}
	var coordinates organisationCoordinates
	err = p.do(ctx, http.MethodGet, path+"/"+domain, nil, true, &coordinates)
	if isCode(err, "organisation_unknown") && !original.Accepted {
		original.InstructionStarted = true
		if err := p.saveOrganisation(original); err != nil {
			return result, err
		}
		var accepted struct {
			Domain string `json:"domain"`
			State  string `json:"state"`
		}
		if err := p.do(ctx, http.MethodPost, path, map[string]any{"slug": slug}, true, &accepted); err != nil {
			return result, err
		}
		if accepted.Domain != domain || accepted.State != "creating" {
			return result, refusal("organisation_coordinates_conflict", "The creation answer changed the selected domain or state; retain the original request.")
		}
		original.Accepted = true
		if err := p.saveOrganisation(original); err != nil {
			return result, err
		}
		return result, &Error{Status: 202, Code: "organisation_pending", Message: "The original organisation instruction is accepted. Run this same create to resume its current verification."}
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
		return result, &Error{Status: 202, Code: "organisation_pending", Message: "The original organisation is still creating. Resume the same command; no new creator is selected."}
	}
	record, err := p.verifyOrganisation(ctx, coordinates, original)
	if err != nil {
		return result, err
	}
	if err := personlocal.InstallMembership(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, original.Registry, "admin:"+original.Domain, p.state.Chain, original.Certificate); err != nil {
		return result, err
	}
	record, err = p.verifyOrganisation(ctx, coordinates, original)
	if err != nil {
		return result, err
	}
	if _, err := p.Status(ctx); err != nil {
		return result, err
	}
	if old, err := os.ReadFile(definitionPath); errors.Is(err, os.ErrNotExist) {
		if err := atomicfile.WriteExclusive(definitionPath, definition, 0644); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	} else if string(old) != string(definition) {
		return result, refusal("definition_conflict", "The target definition changed during creation; it was not overwritten.")
	}
	if err := personlocal.CheckInstalledMembership(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, original.Registry, "admin:"+original.Domain, p.state.Chain, original.Certificate); err != nil {
		return result, err
	}
	result.Status, result.Code, result.Message = "created", "organisation_ready", "Organisation, current original creator and first-admin membership verified at the selected registry."
	result.AdminCertificate, result.Organisation = original.Certificate, record
	return result, nil
}

func (p *Profile) WaitOrganisation(ctx context.Context, slug, directory string, proveHuman bool) (orgcreate.Result, error) {
	for interval := 2 * time.Second; ; {
		result, err := p.CreateOrganisation(ctx, slug, directory, proveHuman)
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
		interval = min(interval*2, 15*time.Second)
	}
}
