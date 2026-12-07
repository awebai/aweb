package main

import (
	"context"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// The hosted lane of `aweb id team create` (O8, aweb-adyx.33): a person who
// holds teams.create in their acting team asks the team's hosted service to
// create a team in the acting team's namespace. The service holds the new
// team's key; the person never does. Its answer that the team is registered
// is a claim until the registry confirms it (confirmHostedTeam).

// confirmHostedTeam establishes, at pin and independently of the service,
// that domain's team name is registered under teamDIDKey and served by base:
// the registry's two anonymous reads, which answer for private teams too
// (docs/awid-sot.md, GET .../key-act and GET .../server). The key act must be
// the create_team act naming teamDIDKey, signed by the controller the
// namespace's _awid establishes at pin (createdTeamAct), and the team's
// server record must verify under that key and name exactly base. Evidence
// that cannot be read leaves the team team_create_unconfirmed; evidence that
// names anything else is team_create_contradicted. Neither is success.
func confirmHostedTeam(ctx context.Context, resolver awid.TXTResolver, pin, domain, name, teamDIDKey, base string) error {
	teamID := awid.BuildTeamID(domain, name)
	unconfirmed := func(what string, err error) error {
		return withErrorClassification("team_create_unconfirmed", fmt.Errorf("the registry at %s could not confirm team %s: %s: %w", pin, teamID, what, err))
	}
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return unconfirmed("the namespace's registry", err)
	}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
		return unconfirmed("the namespace's registry", err)
	}
	act, err := client.GetTeamKeyAct(ctx, pin, domain, name)
	if err != nil {
		return unconfirmed("its key act", err)
	}
	controller, err := client.IDNamespaceController(ctx, domain, pin, authority)
	if err != nil {
		return unconfirmed("the namespace's controller", err)
	}
	if err := createdTeamAct(*act, domain, name, teamDIDKey, controller); err != nil {
		return err
	}
	stored, err := client.GetTeamServerRecord(ctx, pin, domain, name)
	if err != nil {
		return unconfirmed("its server record", err)
	}
	verified, err := awid.VerifyTeamServerRecord(stored.Record, stored.Signature, teamID, teamDIDKey, time.Now())
	if err != nil {
		return teamCreateContradicted(teamID, fmt.Errorf("its server record does not verify under %s: %w", teamDIDKey, err))
	}
	if verified.ServerURL != base {
		return teamCreateContradicted(teamID, fmt.Errorf("its server record names %s, not %s", verified.ServerURL, base))
	}
	return nil
}

// createdTeamAct checks that act is the namespace controller's create_team
// act for domain's team name naming teamDIDKey: a rotation names a key the
// create did not, and the signer must be controller, which the caller
// established from the namespace's DNS, never a key the act or the service
// names.
func createdTeamAct(act awid.TeamKeyActRecord, domain, name, teamDIDKey, controller string) error {
	teamID := awid.BuildTeamID(domain, name)
	if act.TeamID != teamID {
		return teamCreateContradicted(teamID, fmt.Errorf("the registry served the key act of %q", act.TeamID))
	}
	if act.TeamDIDKey != teamDIDKey {
		return teamCreateContradicted(teamID, fmt.Errorf("its current key is %s, not %s", act.TeamDIDKey, teamDIDKey))
	}
	verified, err := awid.VerifyTeamKeyAct(act, domain, name, teamDIDKey)
	if err != nil {
		return teamCreateContradicted(teamID, err)
	}
	if verified.Operation != "create_team" {
		return teamCreateContradicted(teamID, fmt.Errorf("its key was set by %s, not by the team's create", verified.Operation))
	}
	if verified.SignerDIDKey != controller {
		return teamCreateContradicted(teamID, fmt.Errorf("its key act is signed by %s, not by the namespace's controller %s", verified.SignerDIDKey, controller))
	}
	return nil
}

func teamCreateContradicted(teamID string, err error) error {
	return withErrorClassification("team_create_contradicted", fmt.Errorf("the registry contradicts the service's claim for team %s: %w", teamID, err))
}
