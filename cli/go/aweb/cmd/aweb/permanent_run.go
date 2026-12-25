package main

import (
	"context"
	"fmt"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type permanentRunDeclaration struct {
	Organization string `json:"organization"`
	TeamID       string `json:"team_id"`
	Name         string `json:"name"`
	Soul         string `json:"soul"`
	OwnerDID     string `json:"owner_did_aw"`
}

type permanentRunBinding struct {
	permanentRunDeclaration
	Address          string `json:"address"`
	ResidentDID      string `json:"did_aw"`
	DefinitionCommit string `json:"definition_commit"`
	RegistryURL      string `json:"registry_url"`
	ServiceURL       string `json:"service_url"`
}

// This selection comes from the protected native owner context. It is a
// locator whose identity, membership and service must be checked at use.
type permanentResidentSelection struct {
	Home              standinghome.Home
	OwnerDID          string
	CustodySocket     string
	CustodyServiceID  string
	CustodyServiceURL string
	OwnerCertificate  *awid.TeamCertificate
}

type permanentRunOwner struct {
	resolver awid.TXTResolver
	actorDID string
	lookup   func(residentDID, teamID string) (permanentResidentSelection, error)

	foregroundCustody permanentForegroundCustody
	confirmActor      func() error
	retainActor       func(action string, effect func() error) error
}

func (o permanentRunOwner) recheckActor() error {
	if o.confirmActor == nil {
		return nil
	}
	return o.confirmActor()
}

// action names the local effect, for the refusal when the person changed.
func (o permanentRunOwner) withRetainedActor(ctx context.Context, action string, effect func() error) error {
	if o.retainActor == nil {
		return effect()
	}
	return o.retainActor(action, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := o.recheckActor(); err != nil {
			return err
		}
		return effect()
	})
}

func (o permanentRunOwner) selected(binding permanentRunBinding) (permanentResidentSelection, error) {
	if o.actorDID == "" {
		return permanentResidentSelection{}, refuse("permanent_owner_unavailable", "The native owner context has no verified selected person.")
	}
	if o.actorDID != binding.OwnerDID {
		return permanentResidentSelection{}, refuse("permanent_owner_mismatch", "%s answers to %s, and only its owner starts it, on a machine that they added. You are %s.", binding.Address, binding.OwnerDID, o.actorDID)
	}
	if o.lookup == nil {
		return permanentResidentSelection{}, refuse("permanent_resident_unavailable", "The native owner has no protected permanent resident selection.")
	}
	selection, err := o.lookup(binding.ResidentDID, binding.TeamID)
	if err != nil {
		return permanentResidentSelection{}, err
	}
	if selection.OwnerDID != binding.OwnerDID || selection.Home.State != standinghome.StateStanding {
		return permanentResidentSelection{}, refuse("permanent_resident_mismatch", "The protected resident selection does not name the bound owner and standing identity.")
	}
	return selection, nil
}

func (o permanentRunOwner) prepare(ctx context.Context, declaration permanentRunDeclaration) (permanentRunBinding, error) {
	binding, err := o.readApplied(ctx, declaration)
	if err != nil {
		return permanentRunBinding{}, err
	}
	selection, err := o.selected(binding)
	if err != nil {
		return permanentRunBinding{}, err
	}
	_, signed, _, err := o.currentResident(ctx, selection, binding)
	if err != nil {
		return permanentRunBinding{}, err
	}
	if err := o.recheckActor(); err != nil {
		return permanentRunBinding{}, err
	}
	binding.ServiceURL = signed.Base
	return binding, nil
}

// readApplied ties the literal address to a current registered identity and
// requires the signed record to name that identity and owner in this team.
// The paired launcher checks the soul and declaration in the Git blob at
// DefinitionCommit before it places the run.
func (o permanentRunOwner) readApplied(ctx context.Context, declaration permanentRunDeclaration) (permanentRunBinding, error) {
	domain, name, err := awid.ParseTeamID(declaration.TeamID)
	if err != nil || domain != declaration.Organization || name+":"+domain != declaration.TeamID ||
		declaration.Name == "" || declaration.Soul == "" || !awid.RegisteredIDValid(declaration.OwnerDID) {
		return permanentRunBinding{}, usage("permanent run requires an organization, its canonical team, the declared name, soul and owner DID")
	}
	address := domain + "/" + declaration.Name
	if d, n, err := parseAddress(address); err != nil || d != domain || n != declaration.Name {
		return permanentRunBinding{}, usage("permanent run requires a canonical declared address")
	}
	plan, err := readOrgRecord(ctx, o.resolver, domain)
	if err != nil {
		return permanentRunBinding{}, err
	}
	commit, _ := plan.current["definition_commit"].(string)
	if commit == "" {
		return permanentRunBinding{}, refuse("permanent_definition_unavailable", "The applied organization has no definition_commit.")
	}
	resolved, err := namespaceAddress(ctx, plan.client, plan.registryURL, domain, declaration.Name, nil)
	if err != nil {
		return permanentRunBinding{}, fmt.Errorf("read the permanent resident address %s: %w", address, err)
	}
	if resolved.Domain != domain || resolved.Name != declaration.Name || !awid.RegisteredIDValid(resolved.DIDAW) {
		return permanentRunBinding{}, refuse("permanent_address_mismatch", "The registry returned a different address or an invalid resident identity.")
	}
	for _, entry := range plan.current["teams"].([]any) {
		team := entry.(map[string]any)
		if team["team_id"] != declaration.TeamID {
			continue
		}
		for _, entry := range team["permanent_agents"].([]any) {
			agent := entry.(map[string]any)
			if agent["did_aw"] == resolved.DIDAW && agent["owner_did_aw"] == declaration.OwnerDID {
				return permanentRunBinding{
					permanentRunDeclaration: declaration, Address: address, ResidentDID: resolved.DIDAW,
					DefinitionCommit: commit, RegistryURL: plan.registryURL,
				}, nil
			}
		}
	}
	return permanentRunBinding{}, refuse("permanent_declaration_mismatch", "The applied team does not declare %s with that owner.", address)
}

func (o permanentRunOwner) requireApplied(ctx context.Context, binding permanentRunBinding) error {
	applied, err := o.readApplied(ctx, binding.permanentRunDeclaration)
	if err != nil {
		return err
	}
	applied.ServiceURL = binding.ServiceURL
	if applied != binding || binding.ServiceURL == "" {
		return refuse("permanent_declaration_changed", "The current applied declaration differs from the prepared run.")
	}
	return nil
}

func checkPermanentResident(signed standinghome.SignedService, binding permanentRunBinding) error {
	if signed.Team != binding.TeamID || !awid.SameRegistryOrigin(signed.Registry, binding.RegistryURL) ||
		(binding.ServiceURL != "" && signed.Base != binding.ServiceURL) ||
		signed.Identity.StableID != binding.ResidentDID || signed.Identity.Address != binding.Address ||
		signed.Certificate.IdentityScope != awid.IdentityModeGlobal ||
		signed.Certificate.MemberDIDAW != binding.ResidentDID || signed.Certificate.MemberAddress != binding.Address {
		return refuse("permanent_resident_mismatch", "The selected resident does not match the run's exact identity, address, team and service.")
	}
	return nil
}

// currentResident uses current address, chain, team certificate and signed
// service evidence. The mint route checks the certificate's live authority
// again at the effect. Release needs the original resident and service only.
func (o permanentRunOwner) currentResident(ctx context.Context, selection permanentResidentSelection, binding permanentRunBinding) (*aweb.Client, standinghome.SignedService, string, error) {
	client, signed, err := signedTeamClient(ctx, selection.Home, binding.TeamID, func(signed standinghome.SignedService) error {
		return checkPermanentResident(signed, binding)
	})
	if err != nil {
		return nil, signed, "", err
	}
	domain, name, _ := awid.ParseTeamID(binding.TeamID)
	chain, err := awid.IDChainFromBundle(signed.Chain)
	if err != nil {
		return nil, signed, "", err
	}
	issuer := chain.Leaf().Domain()
	status, err := pinnedStatus(ctx, o.resolver, issuer, signed.IdentityRegistry)
	if err != nil {
		return nil, signed, "", err
	}
	registry := awid.NewAWIDRegistryClient(nil, o.resolver)
	if err := registry.TrustRegistryOrigin(binding.RegistryURL); err != nil {
		return nil, signed, "", err
	}
	address, err := namespaceAddress(ctx, registry, binding.RegistryURL, binding.Organization, binding.Name, nil)
	if err != nil {
		return nil, signed, "", fmt.Errorf("read the permanent resident's current address: %w", err)
	}
	_, serviceOrigin, err := awid.CanonicalTeamServerURL(signed.Base)
	if err != nil || address.Domain+"/"+address.Name != binding.Address || address.DIDAW != binding.ResidentDID ||
		address.CurrentDIDKey != signed.Certificate.MemberDIDKey || address.Delivery == nil || address.Delivery.Origin != serviceOrigin {
		return nil, signed, "", refuse("permanent_delivery_mismatch", "The resident's current address, key or delivery does not match its selected service.")
	}
	subject := awid.IDChainSubject{ID: binding.ResidentDID, DIDKey: signed.Certificate.MemberDIDKey,
		TeamMemberDIDAW: signed.Certificate.MemberDIDAW, TeamMemberDIDKey: signed.Certificate.MemberDIDKey}
	verdict := awid.CheckIDChain(signed.Chain, subject, status.IDChainEvidence(ctx, signed.Chain, subject, issuer), issuer)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.Kind == nil || *verdict.Kind != awid.IDCertificateKindAgent ||
		verdict.HumanID == nil || *verdict.HumanID != binding.OwnerDID {
		return nil, signed, "", refuse("permanent_owner_unverified", "The resident's current identity chain does not establish the declared person owner (%s).", verdict.Refusal)
	}
	parent := chain.Leaf().Parent()
	if parent.Kind() != awid.IDParentKindIdentity || parent.ID() != binding.OwnerDID {
		return nil, signed, "", refuse("permanent_owner_mismatch", "The declared person is not the resident's immediate parent.")
	}
	person, err := resolveInvitedPerson(ctx, o.resolver, binding.OwnerDID, issuer, "")
	if err != nil {
		return nil, signed, "", err
	}
	ownerCert := selection.OwnerCertificate
	if ownerCert == nil {
		return nil, signed, "", refuse("permanent_owner_membership_unavailable", "The protected owner selection supplies no signed owner membership.")
	}
	if ownerCert.Team != binding.TeamID || ownerCert.MemberDIDAW != person.id ||
		ownerCert.MemberDIDKey != person.didKey || ownerCert.IdentityScope != awid.IdentityModeGlobal {
		return nil, signed, "", refuse("permanent_owner_membership_mismatch", "The signed membership does not name the current declared person in this team.")
	}
	for _, cert := range []*awid.TeamCertificate{signed.Certificate, ownerCert} {
		if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: binding.RegistryURL, Certificate: cert}); err != nil {
			return nil, signed, "", err
		}
	}
	teamKey, err := verifyTeamServerRead(ctx, o.resolver, binding.RegistryURL, domain, name, binding.TeamID, signed.Base,
		homeTeamReadWithController(selection.Home, domain, name, binding.TeamID, false))
	if err != nil {
		return nil, signed, "", err
	}
	if signed.Certificate.TeamDIDKey != teamKey {
		return nil, signed, "", refuse("permanent_membership_mismatch", "The resident certificate was not signed by the current team key.")
	}
	return client, signed, teamKey, nil
}
