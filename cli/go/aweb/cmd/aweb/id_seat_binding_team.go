package main

import (
	"context"
	"errors"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// seatBindingTeamFacts is r4's TeamFacts: the bound team's signed server
// record as this read verified it.
type seatBindingTeamFacts struct {
	ID          string `json:"id"`
	RegistryURL string `json:"registry_url"`
	APIBase     string `json:"api_base"`
	Verified    bool   `json:"verified"`
	TeamDIDKey  string `json:"-"`
}

// checkSeatBindingTeam reads the bound team's signed server record from the
// bound reader home, through show-server's owner (its recorded pin checked
// against the namespace's _awid record, the record verified under the team's
// current key), and requires it at the bound registry and service base. A
// team with no record is a verified disagreement with the binding; an unreadable
// authority is unavailable, as r4 §3 maps an indeterminate authority read.
// An exact private-metadata refusal selects public controller-signed routing
// evidence through the same owner; it grants no private metadata access. The
// record is read by the bound name and namespace, which the input reader
// already holds to team.ID.
func checkSeatBindingTeam(ctx context.Context, team seatBindingTeam, resolver awid.TXTResolver) (seatBindingTeamFacts, error) {
	home, err := standinghome.Resolve("", &team.ReaderHome)
	if err != nil {
		return seatBindingTeamFacts{}, seatBindingMismatch("team reader home %s: %v", team.ReaderHome, err)
	}
	var shown teamServerOutput
	if team.Admission == "hosted" {
		if _, err := registrysel.CheckPin(ctx, resolver, team.Namespace, team.RegistryURL); err != nil {
			return seatBindingTeamFacts{}, seatBindingUnavailable("verify the hosted team's registry against its namespace: %v", err)
		}
		pin, readErr := recordedTeamPin(home, team.ID, team.Namespace)
		if readErr != nil {
			return seatBindingTeamFacts{}, seatBindingUnavailable("read the hosted team's recorded registry")
		}
		if pin != "" && !awid.SameRegistryOrigin(pin, team.RegistryURL) {
			return seatBindingTeamFacts{}, seatBindingMismatch("the hosted team's recorded registry differs from the binding")
		}
		verified, readErr := readTeamServerWith(ctx, resolver, team.RegistryURL, team.Namespace, team.Name, team.ID,
			homeTeamReadWithController(home, team.Namespace, team.Name, team.ID, false))
		err = readErr
		if err == nil {
			shown = teamServerResult("verified", team.ID, team.RegistryURL, verified)
		}
	} else {
		shown, err = executeTeamShowServer(ctx, home, team.Name, team.Namespace, resolver)
	}
	if err != nil {
		var coded *codedError
		if errors.As(err, &coded) && coded.code == codeTeamRoutingMismatch {
			return seatBindingTeamFacts{}, seatBindingMismatch("team %s's server record from %s: %v", team.ID, team.ReaderHome, err)
		}
		var classified *classifiedError
		var missing *teamServerRecordMissing
		if errors.As(err, &missing) || (errors.As(err, &classified) && classified.classification == "team_server_record_missing") {
			return seatBindingTeamFacts{}, seatBindingMismatch("team %s's server record from %s: %v", team.ID, team.ReaderHome, err)
		}
		return seatBindingTeamFacts{}, seatBindingUnavailable("read team %s's server record from %s: %v", team.ID, team.ReaderHome, err)
	}
	if shown.RegistryURL != team.RegistryURL {
		return seatBindingTeamFacts{}, seatBindingMismatch("team %s is read at registry %s, not the bound %s", team.ID, shown.RegistryURL, team.RegistryURL)
	}
	if shown.ServerURL != team.APIBase {
		return seatBindingTeamFacts{}, seatBindingMismatch("team %s's signed service base is %s, not the bound %s", team.ID, shown.ServerURL, team.APIBase)
	}
	return seatBindingTeamFacts{ID: team.ID, RegistryURL: team.RegistryURL, APIBase: team.APIBase, Verified: true, TeamDIDKey: shown.TeamDIDKey}, nil
}
