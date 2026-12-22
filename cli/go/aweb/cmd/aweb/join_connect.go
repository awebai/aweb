package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// connectJoined connects p, who is now in teamID, to its service, so that
// they can be written to there; the team they act in stays as it was. It reports whether they are connected. The
// service, when it is given, must be the team's. A team that has published
// none is one they are simply in; any other failure is told on errOut and
// leaves them in the team, unconnected.
func connectJoined(ctx context.Context, p *personSelection, service, teamID string, resolver awid.TXTResolver, errOut io.Writer) bool {
	selected, err := loadHumanParent(awconfig.NormalizeDomain(p.Domain), strings.TrimSpace(p.ID))
	if err == nil {
		var membership personMembership
		if membership, err = readPersonMembership(selected, teamID); err == nil && membership.awebURL != "" {
			return true
		}
	}
	if err == nil {
		_, err = connectPerson(ctx, p, service, teamID, false, resolver)
	}
	if err == nil {
		return true
	}
	var none *teamServerRecordMissing
	if !errors.As(err, &none) {
		// The first-run analysis, J15: what could not happen, then the cause.
		fmt.Fprintf(errOut, "You are in %s, but this computer could not connect to its service.\nDetail: %v\n%s", teamID, err, connectAgain(p, teamID))
	}
	return false
}

// connectAgain is how p connects to teamID again: the bare connect when p is
// the person in use here, which is whom it connects; else the connect after
// the command that switches to p's saved sign-in; else, for a person who
// holds their own key here, the connect naming them (aweb-expert-reviewer's
// return of PR 594, item 2).
func connectAgain(p *personSelection, teamID string) string {
	connect := "aweb team connect --team " + shellQuoteIfNeeded(teamID)
	if selected, err := personlocal.Selected(); err == nil && selected.ID == strings.TrimSpace(p.ID) {
		return "To try again, run:\n\n  " + connect + "\n"
	}
	if saved, err := founderauth.SignIns(); err == nil {
		for _, s := range saved {
			if s.ID == strings.TrimSpace(p.ID) {
				return "To try again, switch to " + s.Name() + " and connect, with:\n\n  " + s.SelectCommand() + "\n  " + connect + "\n"
			}
		}
	}
	return "To try again, run:\n\n  " + connect + " --human " + shellQuoteIfNeeded(p.ID) + " --human-domain " + shellQuoteIfNeeded(awconfig.NormalizeDomain(p.Domain)) + "\n"
}

// askPassphraseOnce makes p's passphrase, once given, serve every signature
// of one command, until forget wipes it.
func askPassphraseOnce(p *personSelection) (forget func()) {
	var given []byte
	if ask := p.Prompt; ask != nil {
		p.Prompt = func(prompt string) ([]byte, error) {
			if given == nil {
				answer, err := ask(prompt)
				if err != nil {
					return nil, err
				}
				given = append([]byte{}, answer...)
				return answer, nil
			}
			// The caller wipes what it is given.
			return append([]byte{}, given...), nil
		}
	}
	return func() { wipeBytes(given); given = nil }
}
