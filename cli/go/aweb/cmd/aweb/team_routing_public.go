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
	key, err := client.CurrentTeamKey(ctx, pin, domain, name, authority)
	var unproved *awid.TeamKeyUnprovedError
	if errors.As(err, &unproved) {
		return "", teamRoutingMismatch(teamID, unproved.Err)
	}
	if err != nil {
		return "", teamRoutingUnavailable(teamID, err)
	}
	if named := awid.BuildTeamID(domain, name); named != teamID {
		return "", teamRoutingMismatch(teamID, fmt.Errorf("the key act names team %q", named))
	}
	return key, nil
}

func teamRoutingMismatch(teamID string, err error) error {
	return withErrorCode(codeTeamRoutingMismatch, fmt.Errorf("public routing for team %s does not verify: %w; ask the namespace controller to correct its key act or the team operator to republish its signed server record", teamID, err))
}

func teamRoutingUnavailable(teamID string, err error) error {
	return withErrorCode(codeTeamRoutingUnavailable, fmt.Errorf("public routing authority for team %s could not be read: %w; restore the namespace's DNS and pinned registry evidence, then retry", teamID, err))
}
