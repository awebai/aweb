package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded invite (seat-binding r4 §4, the invite row): the bound
// machine's invitation for this binding's local seat, fixed once. The
// attempt is stamped on the invitation in the write that keeps it, under the
// issuer's lock, so the same attempt answers the kept invitation again, even
// once void or expired, and another attempt for this binding refuses. A new
// invitation needs the seat created and not yet issued and the machine,
// team, same-registry and membership checks of before_issue.

// afterGuardedInviteChecks, when set by a test, runs after a new
// invitation's checks and before it is fixed.
var afterGuardedInviteChecks func()

type guardedInviteOutput struct {
	idChildInviteOutput
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
	// Status is done for a new invitation, replayed for a kept one.
	Status string `json:"status"`
}

// runGuardedInvite is `id child invite --expected-binding-file F`.
func runGuardedInvite(cmd *cobra.Command, file, kind, recipient string, expires time.Duration) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"subject-id", "as-root", "human", "human-domain", "root-domain", "root-registry"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded invite is the machine's, for its local seat", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "invite")
	if err != nil {
		return err
	}
	if kind != effect.arguments["kind"] || recipient != effect.arguments["recipient"] ||
		expires != time.Duration(effect.arguments["expires_seconds"].(int64))*time.Second {
		return seatBindingMismatch("--kind, --recipient and --expires are not the effect's arguments")
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	out, err := executeGuardedInvite(cmd.Context(), home, effect, teamServiceResolver)
	if err != nil {
		return guardedLockRefusal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

func executeGuardedInvite(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedInviteOutput, error) {
	b := effect.binding
	bound, err := standinghome.Resolve("", &b.Issuer.IdentityHome)
	if err != nil || bound.Root != home.Root {
		return guardedInviteOutput{}, seatBindingMismatch("the invite is the bound machine's, in %s, not %s's", b.Issuer.IdentityHome, home.Root)
	}
	if _, err := bindingSeat(b, effect.seat); err != nil {
		return guardedInviteOutput{}, err
	}
	answer := func(out idChildInviteOutput, status string) guardedInviteOutput {
		return guardedInviteOutput{idChildInviteOutput: out, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent, Status: status}
	}
	// A kept invitation of this attempt is answered from the record alone.
	kept, err := keptInvitation(effect, issuerInvitations(home))
	if err != nil {
		return guardedInviteOutput{}, err
	}
	if kept != nil {
		return answer(inviteOutput(kept), "replayed"), nil
	}

	if err := checkSeatCreated(b, effect.seat); err != nil {
		return guardedInviteOutput{}, err
	}
	machine, err := checkSeatBindingMachine(ctx, b.Issuer, b.Person, resolver)
	if err != nil {
		return guardedInviteOutput{}, err
	}
	team, err := checkSeatBindingTeam(ctx, b.Team, resolver)
	if err != nil {
		return guardedInviteOutput{}, err
	}
	if _, err := checkSeatBindingCreatable(ctx, b, machine, team, *effect.membership, resolver); err != nil {
		return guardedInviteOutput{}, err
	}
	if afterGuardedInviteChecks != nil {
		afterGuardedInviteChecks()
	}
	status := "done"
	out, err := executeIDChildInvite(ctx, issuerSelection{Home: home}, idChildInviteRequest{
		Kind: "agent", Recipient: effect.arguments["recipient"].(string),
		Expires:  time.Duration(effect.arguments["expires_seconds"].(int64)) * time.Second,
		Resolver: resolver,
		Retain: func(store awid.IDInvitationStore, inv *awid.IDInvitation) (*awid.IDInvitation, error) {
			kept, err := keptInvitation(effect, store)
			if err != nil || kept != nil {
				status = "replayed"
				return kept, err
			}
			inv.Effects = &awid.IDInvitationEffects{Invite: effect.stamp()}
			return nil, nil
		},
	})
	if err != nil {
		return guardedInviteOutput{}, err
	}
	return answer(out, status), nil
}

// keptInvitation is the invitation store keeps for effect's binding, read
// from every invitation: nil when there is none, the invitation when exactly
// one is this attempt's, and a refusal for another attempt, a stamp that is
// not whole, two invitations of the attempt, or a store that cannot all be
// read, none of which is ever taken for absence.
func keptInvitation(effect seatBindingEffect, store awid.IDInvitationStore) (*awid.IDInvitation, error) {
	return keptInvitationFor(effect, store, func(e *awid.IDInvitationEffects) *awid.IDEffectStamp { return e.Invite })
}

// keptInvitationFor is keptInvitation for the operation stampOf selects.
func keptInvitationFor(effect seatBindingEffect, store awid.IDInvitationStore, stampOf func(*awid.IDInvitationEffects) *awid.IDEffectStamp) (*awid.IDInvitation, error) {
	invitations, err := store.Invitations()
	if err != nil {
		return nil, seatBindingMismatch("the machine's invitations cannot all be read: %v", err)
	}
	var kept *awid.IDInvitation
	for _, inv := range invitations {
		if inv.Effects == nil {
			continue
		}
		same, err := effect.sameAttempt(stampOf(inv.Effects), "invitation "+inv.InvitationID)
		if err != nil {
			return nil, err
		}
		if same && kept != nil {
			return nil, seatBindingMismatch("invitations %s and %s both hold binding %s's %s attempt; they are kept as they are", kept.InvitationID, inv.InvitationID, effect.binding.BindingID, effect.operation)
		}
		if same {
			kept = inv
		}
	}
	return kept, nil
}

// issuerInvitations is a standing issuer home's invitation store.
func issuerInvitations(home standinghome.Home) awid.IDInvitationStore {
	return awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(home.Root)}
}

func inviteOutput(inv *awid.IDInvitation) idChildInviteOutput {
	return idChildInviteOutput{InvitationID: inv.InvitationID, Parent: inv.Parent, Domain: inv.Domain, Kind: inv.Kind, ExpiresAt: inv.ExpiresAt}
}
