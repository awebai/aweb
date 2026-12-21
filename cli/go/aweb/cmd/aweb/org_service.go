package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// serveFounding has a service serve the teams of the own-domain founding
// out, as id team register and set-server do for one team. The hosted registry
// defaults to the hosted service. With another registry and no named service,
// the teams keep their existing state. The result records the published service.
func serveFounding(ctx context.Context, out *orgcreate.Result, service string, resolver awid.TXTResolver) error {
	named := service != ""
	if !named && out.Registry == orgcreate.DefaultFounderRegistry {
		service = foundercli.DefaultTeamService
	}
	source := founderTeamAuthority(out.KeysDirectory, resolver)
	for _, teamID := range []string{out.MainTeamID, out.AdminTeamID} {
		if teamID == "" {
			continue
		}
		if err := serveTeam(ctx, teamID, service, named, resolver, source); err != nil {
			err = fmt.Errorf("%s is made, but its team %s could not be connected to its service: %w", out.Name, teamID, err)
			var refused *refusal
			if errors.As(err, &refused) {
				return &orgcreate.Error{Code: refused.code, Message: err.Error(), Cause: err}
			}
			return err
		}
	}
	// A team that had a server keeps it, whichever was meant here.
	serving, err := publishedServer(ctx, out.Domain, "admin", resolver, source)
	var none *teamServerRecordMissing
	if errors.As(err, &none) {
		return nil
	}
	if err != nil {
		return err
	}
	out.Service = serving
	out.DeliveryOriginCommand, out.DeliveryOriginUnchecked = deliveryOriginCommand(ctx, out, resolver)
	return nil
}

// deliveryOriginCommand is the command that names the service's origin as
// the founding's namespace delivery origin, or nothing when the namespace
// already names one. Setting it is the controller's separate step
// (docs/own-domain-install.md): mail from another server reaches the
// namespace's addresses only through that origin, while mail on the same
// service needs none. It is advice, so a namespace that cannot be read gives
// the command unchecked rather than failing the founding.
func deliveryOriginCommand(ctx context.Context, out *orgcreate.Result, resolver awid.TXTResolver) (string, bool) {
	_, origin, err := awid.CanonicalTeamServerURL(out.Service)
	if err != nil {
		return "", false
	}
	command := "aweb id namespace set-delivery-origin --domain " + out.Domain + " --origin " + origin +
		" --founder-home " + shellQuoteIfNeeded(out.KeysDirectory)
	registry, err := registrysel.Client(resolver, out.Registry)
	if err != nil {
		return command, true
	}
	namespace, _, err := registry.GetNamespaceAt(ctx, out.Registry, out.Domain)
	if err != nil {
		return command, true
	}
	if strings.TrimSpace(namespace.DefaultDeliveryOrigin) != "" {
		return "", false
	}
	return command, false
}

func connectFounding(ctx context.Context, out *orgcreate.Result, resolver awid.TXTResolver, errOut io.Writer) {
	if out.Service == "" || out.MainTeamID == "" || out.Selection != nil {
		return
	}
	if named, err := selectionNames(out.FounderID, out.Domain); err != nil || !named {
		return
	}
	person := &personSelection{ID: out.FounderID, Domain: out.Domain, Show: errOut}
	personAt(person)
	defer askPassphraseOnce(person)()
	out.Connected = connectJoined(ctx, person, "", out.MainTeamID, resolver, errOut)
}

// serveFounderTeam has the service of the admin team of the founding at home,
// if it has one, serve teamID too, and connects the founder, where they are
// the person signed in here. It answers the service that serves teamID.
func serveFounderTeam(ctx context.Context, home, teamID string, resolver awid.TXTResolver, errOut io.Writer) (string, error) {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return "", err
	}
	source := founderTeamAuthority(home, resolver)
	var none *teamServerRecordMissing
	service, err := publishedServer(ctx, domain, "admin", resolver, source)
	if err != nil && !errors.As(err, &none) {
		return "", err
	}
	if err := serveTeam(ctx, teamID, service, false, resolver, source); err != nil {
		return "", err
	}
	serving, err := publishedServer(ctx, domain, name, resolver, source)
	if errors.As(err, &none) {
		return "", nil
	}
	if err != nil || !foundedHere(domain) {
		return serving, err
	}
	selection, err := personlocal.Selected()
	if err != nil {
		return "", err
	}
	person := &personSelection{ID: selection.ID, Domain: selection.Domain, Show: errOut}
	personAt(person)
	defer askPassphraseOnce(person)()
	connectJoined(ctx, person, "", teamID, resolver, errOut)
	return serving, nil
}

// serveTeam registers teamID with service and publishes that it serves it. A
// team that has a server keeps it; named refuses one that is not service.
// Without service, a team that has none goes without.
func serveTeam(ctx context.Context, teamID, service string, named bool, resolver awid.TXTResolver, source teamAuthoritySource) error {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return err
	}
	current, err := publishedServer(ctx, domain, name, resolver, source)
	var missing *teamServerRecordMissing
	if err == nil {
		if named && current != service {
			return refuse("team_served_elsewhere", "it is served at %s. To change that, use aweb id team set-server", current)
		}
		return nil
	}
	if !errors.As(err, &missing) {
		return err
	}
	if service == "" {
		return nil
	}
	if _, err := registerTeamWithService(ctx, teamID, service, resolver, source); err != nil {
		return err
	}
	_, err = setTeamServer(ctx, name, domain, service, resolver, source)
	return err
}

// publishedServer is the service that domain's team name publishes.
func publishedServer(ctx context.Context, domain, name string, resolver awid.TXTResolver, source teamAuthoritySource) (string, error) {
	authority, err := source(ctx, domain, name)
	if err != nil {
		return "", err
	}
	defer authority.close()
	team := authority.team
	verified, err := readTeamServerWith(ctx, resolver, team.pin, team.domain, team.name, team.teamID, authority.read)
	if err != nil {
		return "", err
	}
	return verified.ServerURL, nil
}
