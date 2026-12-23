package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

// cancelReplacementOutput is aweb auth cancel-replacement's answer: the
// state ("cancelled", "too_late", "frozen", "none_pending" or "declined")
// and the replacement it is about.
type cancelReplacementOutput struct {
	State       string `json:"state"`
	Replaced    string `json:"replaced"`
	Replacement string `json:"replacement,omitempty"`
	MovesAt     string `json:"moves_at,omitempty"`
}

// newAuthCancelReplacementCommand is aweb auth cancel-replacement
// (aweb-aegm.25.3; name aweb-fable 5c9d315a): the old key of the person in
// use here stops a replacement of their ID they did not ask for. It looks the
// pending replacement up, asks once, and cancels it.
func newAuthCancelReplacementCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "cancel-replacement",
		Short: "Stop a replacement of your ID that you did not ask for",
		Long: "Stop a replacement of your ID that you did not ask for.\n\n" +
			"Someone who signs in with your email and a new key starts a replacement of\n" +
			"your ID, which waits before it moves your account to the new ID. Run this as\n" +
			"the person in use on this computer, whose key is the ID being replaced: it\n" +
			"finds the pending replacement, shows it, asks once, and cancels it with that\n" +
			"key. Your account is then bound to your ID again. When nothing is pending,\n" +
			"it says so.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			selection, err := personlocal.Selected()
			if err != nil {
				return err
			}
			out, err := executeCancelReplacement(cmd.Context(), selection, replacementAtTerminal, awid.TerminalConfirmPrompt())
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatCancelReplacement)
		},
	}
}

// replacementAtTerminal is the person at an interactive terminal that the
// cancel's one question needs.
var replacementAtTerminal = humanAtTerminal

// executeCancelReplacement cancels the pending replacement of selection's
// ID, signed by its own key, at the hosted service it signed in through
// (Pilot, lost-key branch 0b3e212: the lookup, then the cancel). A person
// that did not sign in through a hosted service has no replacement to
// cancel.
func executeCancelReplacement(ctx context.Context, selection personlocal.Selection, terminal func() error, confirm awid.ConfirmPrompt) (cancelReplacementOutput, error) {
	if selection.Kind != "hosted" || selection.Origin == "" {
		return cancelReplacementOutput{}, refuse("replacement_not_hosted", "%s did not sign in through a hosted service, so no replacement of it can be pending there.", selection.Name())
	}
	if err := terminal(); err != nil {
		return cancelReplacementOutput{}, err
	}
	person, err := founderauth.OpenSelectedPerson(ctx, selection.ID, selection.Domain)
	if err != nil {
		return cancelReplacementOutput{}, err
	}
	defer person.Close()
	client := awid.PersonReplaceClient{
		Origin: selection.Origin,
		Signer: func(payload []byte) (string, []byte, error) {
			return person.Sign(payload, "stop the replacement of "+selection.ID)
		},
		Now: func() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") },
	}
	pending, err := client.Lookup(ctx, selection.ID)
	if err != nil {
		return cancelReplacementOutput{}, replacementRefusal(err)
	}
	if pending == nil {
		return cancelReplacementOutput{State: "none_pending", Replaced: selection.ID}, nil
	}
	out := cancelReplacementOutput{Replaced: pending.Replaced, Replacement: pending.Replacement, MovesAt: pending.MovesAt}
	when := ""
	if pending.MovesAt != "" {
		when = " (moves at " + pending.MovesAt + ")"
	}
	yes, err := confirm(fmt.Sprintf("Cancel the replacement of %s by %s%s? [y/N] ", pending.Replaced, pending.Replacement, when))
	if err != nil {
		return cancelReplacementOutput{}, err
	}
	if !yes {
		out.State = "declined"
		return out, nil
	}
	if out.State, err = client.Cancel(ctx, *pending); err != nil {
		return cancelReplacementOutput{}, replacementRefusal(err)
	}
	return out, nil
}

// replacementRefusal says a hosted refusal in words, keeping its code.
func replacementRefusal(err error) error {
	var refused *awid.PersonReplaceError
	if !errors.As(err, &refused) {
		return err
	}
	switch refused.Code {
	case "not_the_old_key":
		return refuse(refused.Code, "The service does not hold this key as your ID's current key, so it cannot cancel for it.")
	case "evidence_unavailable":
		return refuse(refused.Code, "The service could not read the registry just now; nothing was cancelled. Run the command again.")
	case "replacement_unknown", "claims_differ":
		return refuse(refused.Code, "The service no longer knows this replacement as it was looked up; nothing was cancelled. Run the command again.")
	}
	return refuse("replacement_refused", "%v; nothing was cancelled.", err)
}

func formatCancelReplacement(v any) string {
	out := v.(cancelReplacementOutput)
	switch out.State {
	case "cancelled":
		return fmt.Sprintf("The replacement of %s by %s is cancelled: your account is bound to %s again.\n", out.Replaced, out.Replacement, out.Replaced)
	case "too_late":
		return fmt.Sprintf("Too late to cancel the replacement of %s by %s: the wait has ended or the move has begun.\n", out.Replaced, out.Replacement)
	case "frozen":
		return fmt.Sprintf("The replacement of %s by %s is held: someone has said the key was stolen, and an operator decides.\n", out.Replaced, out.Replacement)
	case "declined":
		return "Nothing was cancelled.\n"
	}
	return fmt.Sprintf("No replacement of %s is pending.\n", out.Replaced)
}
