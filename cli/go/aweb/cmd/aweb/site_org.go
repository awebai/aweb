package main

import (
	"context"

	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

// servedOrganizations is the organizations the person signed in with
// selection is in at their service: made by them or joined, on the site or
// from any machine (founderauth.Organisations). It is the service's word
// for which there are; a command that acts in one reads it at its registry.
// Beside them, undirected is those that have no directory on this computer.
func servedOrganizations(ctx context.Context, selection personlocal.Selection) (served []founderauth.Organisation, undirected []founderauth.Organisation, err error) {
	p, err := openSignIn(selection)
	if err != nil {
		return nil, nil, err
	}
	defer p.Close()
	if served, err = p.Organisations(ctx); err != nil {
		return nil, nil, err
	}
	undirected, err = p.Undirected(served)
	return served, undirected, err
}

// openSignIn opens the sign-in selection was made by.
func openSignIn(selection personlocal.Selection) (*founderauth.Profile, error) {
	return founderauth.OpenExisting(founderauth.Options{Origin: selection.Origin, Address: selection.Address, Home: selection.Home,
		Registry: selection.Registry, Domain: selection.Domain, Resolver: teamServiceResolver})
}

// connectServedOrganization is `aweb org create NAME` for an organization
// the person signed in already has at their service, which this sign-in did
// not start making: one made on the site, or on another computer. It gives
// the organization its directory here (founderauth.ConnectOrganisation) and
// answers as a creation does, with the next commands. It reports false, and
// does nothing, for every other case, which is a creation's: nobody signed
// in at a service, a session that has ended, a name the service does not
// have for this person, or a creation this sign-in started and resumes. A
// list that cannot be read is refused, since it may hold the name.
// connect connects a person whose key is here to their first team's
// service; the service connects one whose key it holds.
func connectServedOrganization(cmd *cobra.Command, name string, connect func(ctx context.Context, id, domain, teamID string) bool) (bool, error) {
	selection, err := personlocal.SignedIn()
	if err != nil || selection.Kind != "hosted" || founderauth.SessionStateOf(selection.Home) != "held" {
		return false, nil
	}
	p, err := openSignIn(selection)
	if err != nil {
		return false, nil
	}
	defer p.Close()
	budget, _ := cmd.Flags().GetDuration("timeout")
	ctx := cmd.Context()
	if budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	if selection.ID == "" {
		// Somebody who had no ID when they signed in here may have begun in
		// the browser since. A session that cannot be read is the
		// creation's to report.
		if _, err := p.Status(ctx); err != nil || p.Held() == nil {
			return false, nil
		}
		selection = p.Selection()
		if _, err := personlocal.SelectForCompletion(selection); err != nil {
			return true, err
		}
	}
	asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
	organizations, err := p.Organisations(ctx)
	if err != nil {
		// Whether the person has NAME already is not known, so nothing is
		// made: a second organization of that name is not what they asked.
		return true, foundercli.WriteAnswer(cmd, asJSON, orgcreate.Result{Status: "pending", Name: name, CreationGrade: "unproved"}, err)
	}
	var served *founderauth.Organisation
	for i := range organizations {
		if organizations[i].Name == name {
			served = &organizations[i]
		}
	}
	if served == nil {
		return false, nil
	}
	if started, err := p.StartedHere(served.Domain); err != nil || started {
		return false, err
	}
	if cmd.Flags().Changed("member-name") {
		return true, usage("--member-name names you in an organization you make; you are already in %s", served.Domain)
	}
	result, err := p.ConnectOrganisation(ctx, *served, "")
	held := p.Held() != nil
	// The sign-in is released before the same person signs again.
	p.Close()
	if err == nil && !held && result.MainTeamID != "" {
		result.Connected = connect(ctx, result.FounderID, selection.Domain, result.MainTeamID)
	}
	return true, foundercli.WriteAnswer(cmd, asJSON, result, err)
}
