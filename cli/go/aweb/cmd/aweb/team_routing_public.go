package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

const (
	codeTeamRoutingMismatch    = "team_routing_mismatch"
	codeTeamRoutingUnavailable = "team_routing_unavailable"
)

// privateTeamMetadataRefusal selects only GetTeam's parsed private-team
// refusal. IsTeamPrivateError also accepts legacy diagnostic prose; that
// compatibility rule must not authorize another remote lookup.
func privateTeamMetadataRefusal(err error) bool {
	var registry *awid.RegistryError
	return errors.As(err, &registry) && registry.StatusCode == http.StatusForbidden && registry.Code == awid.RegistryCodeTeamPrivate
}

// readPublicTeamRoutingKey establishes a current routing key without granting
// private metadata access. The latest controller-signed create OR rotation
// names the key (docs/awid-sot.md, GET .../key-act). Unlike O8's createdTeamAct,
// this read does not prove that an original creation used that key. Nor may it
// replace an admission's immutable original key.
func readPublicTeamRoutingKey(ctx context.Context, client *awid.RegistryClient, resolver awid.TXTResolver, pin, domain, name, teamID string) (string, error) {
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return "", teamRoutingUnavailable(teamID, err)
	}
	act, err := client.GetTeamKeyAct(ctx, pin, domain, name)
	if err != nil {
		return "", teamRoutingUnavailable(teamID, err)
	}
	if teamID != awid.BuildTeamID(domain, name) || act.TeamID != teamID {
		return "", teamRoutingMismatch(teamID, fmt.Errorf("the key act names team %q", act.TeamID))
	}
	key, err := awid.ExtractPublicKey(act.TeamDIDKey)
	if err != nil || awid.ComputeDIDKey(key) != act.TeamDIDKey {
		return "", teamRoutingMismatch(teamID, fmt.Errorf("the key act has no canonical team key"))
	}
	verified, err := awid.VerifyTeamKeyAct(*act, domain, name, act.TeamDIDKey)
	if err != nil {
		return "", teamRoutingMismatch(teamID, err)
	}
	controller, err := client.IDNamespaceController(ctx, domain, pin, authority)
	if err != nil {
		return "", teamRoutingUnavailable(teamID, err)
	}
	if verified.SignerDIDKey != controller {
		return "", teamRoutingMismatch(teamID, fmt.Errorf("the key act signer is not the namespace's independently established controller"))
	}
	return verified.TeamDIDKey, nil
}

func teamRoutingMismatch(teamID string, err error) error {
	return withErrorCode(codeTeamRoutingMismatch, fmt.Errorf("public routing for team %s does not verify: %w; ask the namespace controller to correct its key act or the team operator to republish its signed server record", teamID, err))
}

func teamRoutingUnavailable(teamID string, err error) error {
	return withErrorCode(codeTeamRoutingUnavailable, fmt.Errorf("public routing authority for team %s could not be read: %w; restore the namespace's DNS and pinned registry evidence, then retry", teamID, err))
}
