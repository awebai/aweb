package orgcreate

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/registryselection"
)

// VerifyPublic uses only the public original answer and newly acquired registry
// and DNS evidence. It never loads a founder home, signing key or local receipt.
// absence is an engineering control, not a substitute for a current success.
func VerifyPublic(ctx context.Context, expected Result, absence bool) error {
	original, err := awid.ParseAWIDTXTRecord(expected.DNS.Value, expected.DNS.Name)
	if err != nil {
		return err
	}
	if expected.Domain == "" || expected.DNS.Name != awid.AWIDTXTName(expected.Domain) || !awid.SameRegistryOrigin(original.RegistryURL, expected.Registry) {
		return fmt.Errorf("public expectation has crossed namespace/registry")
	}
	if err := requireModernRegistry(expected.Registry); err != nil {
		return err
	}
	c := awid.NewAWIDRegistryClient(nil, nil)
	if err := c.TrustRegistryOrigin(expected.Registry); err != nil {
		return err
	}
	if absence {
		if _, _, err := c.GetNamespaceAt(ctx, expected.Registry, expected.Domain); !absent(err) {
			return fmt.Errorf("namespace absence was not established: %v", err)
		}
		if _, err := c.ResolveKeyAt(ctx, expected.Registry, expected.FounderID); !absent(err) {
			return fmt.Errorf("subject absence was not established: %v", err)
		}
		return nil
	}
	current, err := registryselection.CheckPin(ctx, nil, expected.Domain, expected.Registry)
	if err != nil {
		return err
	}
	if current.Inherited || current.ControllerDID != original.ControllerDID || !awid.SameRegistryOrigin(current.RegistryURL, expected.Registry) {
		return fmt.Errorf("current DNS differs from the original")
	}
	s := &state{Domain: expected.Domain, Registry: expected.Registry, ControllerDID: original.ControllerDID, FounderID: expected.FounderID, FounderDID: expected.FounderKey, Chain: expected.FounderChain, Organisation: expected.Organisation, AdminCertificate: expected.AdminCertificate, MainCertificate: expected.MainCertificate}
	if s.AdminCertificate == nil {
		return fmt.Errorf("original admin certificate is absent")
	}
	s.AdminDID, s.MemberName = s.AdminCertificate.TeamDIDKey, s.AdminCertificate.Alias
	if s.MainCertificate != nil {
		s.MainDID = s.MainCertificate.TeamDIDKey
	}
	op := &operation{state: s}
	if expected.AdminTeamID != "admin:"+s.Domain || expected.MainTeamID != op.mainTeamID() {
		return fmt.Errorf("public answer names other teams than the founding's")
	}
	for _, team := range op.teams() {
		certificate := team.certificate
		if certificate.Team != team.id || certificate.MemberDIDAW != s.FounderID || certificate.MemberDIDKey != s.FounderDID || certificate.IdentityScope != "global" || certificate.Alias != op.memberName() {
			return fmt.Errorf("public certificate has crossed founder coordinates")
		}
	}
	if err := op.checkChain(); err != nil {
		return err
	}
	namespace, _, err := c.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil {
		return err
	}
	if err := op.namespace(namespace); err != nil {
		return err
	}
	if err := op.record(namespace); err != nil {
		return err
	}
	if err := op.currentFounder(ctx, c); err != nil {
		return err
	}
	for _, team := range op.teams() {
		act, err := c.GetTeamKeyAct(ctx, s.Registry, s.Domain, team.name)
		if err != nil {
			return err
		}
		if err := op.teamAct(current, team, act); err != nil {
			return err
		}
		public, err := awid.ExtractPublicKey(act.TeamDIDKey)
		if err != nil {
			return err
		}
		if err := awid.VerifyTeamCertificate(team.certificate, public); err != nil {
			return err
		}
		if err := c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: s.Registry, Certificate: team.certificate}); err != nil {
			return err
		}
	}
	return nil
}
