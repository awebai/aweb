package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// heldApplyWait is how long a command waits for the yes to an apply in the
// browser, as long as the service keeps it.
const heldApplyWait = 30 * time.Minute

// heldApplyEnds says how an apply that a person was asked for in the browser
// ended without effect.
var heldApplyEnds = map[string]string{
	"declined": "You said no in the browser, so nothing of aweb-org.yaml was put into effect.",
	"expired":  "The yes wasn't given in time, or couldn't be carried out in time, so nothing of aweb-org.yaml was put into effect. Run the same command again to be asked again.",
}

// appliedInBrowser waits until the apply that now stands is in effect: it shows
// the page once where a yes is still needed, with the whole commit to compare,
// and reads on until the service says how it ended.
func appliedInBrowser(ctx context.Context, show io.Writer, poll time.Duration, commit string, now founderauth.HeldApply, read func(context.Context) (founderauth.HeldApply, error)) error {
	shown := false
	for until := time.Now().Add(heldApplyWait); ; {
		switch now.State {
		case "applied":
			return nil
		case "declined", "expired":
			return refuse("apply_"+now.State, "%s", heldApplyEnds[now.State])
		case "refused":
			why, ok := hostedApplyRefusals[now.Reason]
			if !ok {
				why = "the service gave the reason " + now.Reason + ". Run aweb org plan to see how the organization stands"
			}
			return refuse("apply_refused", "aweb-org.yaml wasn't put into effect: %s.", why)
		}
		if now.ApproveURL != "" && !shown {
			fmt.Fprintf(show, "To put aweb-org.yaml into effect, say yes in your browser:\n  %s\n%s", termtext.Line(now.ApproveURL), heldCompares(commit, ""))
			shown = true
		}
		if !time.Now().Before(until) {
			return refuse("apply_pending", "Still waiting for your yes in the browser. Give it there, then run the same command again: it goes on.")
		}
		if err := waitOnce(ctx, poll); err != nil {
			return refuse("apply_pending", "Still waiting for your yes in the browser. Give it there, then run the same command again: it goes on.")
		}
		var err error
		if now, err = read(ctx); err != nil {
			return heldApplyRefused(err)
		}
	}
}

// heldCompares is what the person compares with the page before their yes, by
// the names that the page has for it: the whole commit, since a short one can be
// made to match, and for a new agent the code of its key.
func heldCompares(commit, agentCode string) string {
	said := "Compare with the page:\n  Commit      " + commit + "\n"
	if agentCode != "" {
		said += "  Agent code  " + agentCode + "\n"
	}
	return said + "Waiting for your yes…\n"
}

// onlyTheAgent says before the yes that a file changes nothing else: the page
// can't, since the service can't read the file.
const onlyTheAgent = "Nothing else in the file changes what runs."

// heldApplyRefused is the service's refusal of an asking, in the words that a
// refused apply has.
func heldApplyRefused(err error) error {
	var refused *founderauth.Error
	if errors.As(err, &refused) && hostedApplyRefusals[refused.Code] != "" {
		return refuse(refused.Code, "aweb-org.yaml wasn't put into effect: %s.", hostedApplyRefusals[refused.Code])
	}
	return heldRefusal(err)
}

// applyHeldOrg applies plan's record for a person whose key their service
// holds: by their yes in the browser, in place of their signature here.
func applyHeldOrg(ctx context.Context, held *founderauth.Profile, show io.Writer, plan *orgPlan) error {
	domain := plan.record["domain"].(string)
	id, now, err := held.AskApply(ctx, domain, plan.record, plan.current)
	if err != nil {
		return heldApplyRefused(err)
	}
	commit, _ := plan.record["definition_commit"].(string)
	return appliedInBrowser(ctx, show, heldInvitePoll, commit, now, func(ctx context.Context) (founderauth.HeldApply, error) {
		return held.AppliedNow(ctx, domain, id)
	})
}
