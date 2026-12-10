package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// serveFounding has a service serve the teams of the own-domain founding
// out, as id team register and set-server do for one team, and connects the
// founder to the first of them. Without service it is the hosted one where
// the hosted registry records the organisation; another registry's needs
// naming, and its teams are left as they are until it is.
// out says which service serves them, if one does.
func serveFounding(ctx context.Context, out *orgcreate.Result, service string, resolver awid.TXTResolver, errOut io.Writer) error {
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
	if out.MainTeamID != "" {
		person := &personSelection{ID: out.FounderID, Domain: out.Domain, Show: errOut}
		personAt(person)
		defer askPassphraseOnce(person)()
		out.Connected = connectJoined(ctx, person, "", out.MainTeamID, resolver, errOut)
	}
	return nil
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
