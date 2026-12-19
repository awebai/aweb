//go:build !windows

package wake

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestPermanentGrantlessRetirementFencesOriginalRun(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		name := "committed"
		if sealed {
			name = "sealed"
		}
		t.Run(name, func(t *testing.T) {
			store := permanentTestStore(t)
			reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000051", "00000000-0000-0000-0000-000000000052")
			request := PermanentRecoveryTarget{Home: reg.Home, RunID: reg.Permanent.RunID}
			cfg := permanentBrokerFixture(t, store)
			cfg.RecoverPermanentMint = func(context.Context, PermanentRecoveryTarget) (PermanentMintRecovery, error) {
				return PermanentMintRecovery{}, errors.New("possible post with no exact grant")
			}
			b, err := NewBroker(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := b.RecoverPermanentReceiver(t.Context(), request); err != nil || got.Status != "pending" || got.GrantID != "" {
				t.Fatalf("unmatched possible dispatch certified closure: %+v %v", got, err)
			}
			history, err := store.readPermanentHistory()
			if err != nil || len(history.Fences) != 0 {
				t.Fatalf("unmatched owner evidence wrote a fence: %v", err)
			}
			target := permanentTestTarget(reg, store.Dir())
			want := permanentNotAdmitted
			if sealed {
				want, target.GrantID = permanentSealedNotAdmitted, ""
			}
			proof, err := json.Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			cfg.RecoverPermanentMint = func(_ context.Context, requested PermanentRecoveryTarget) (PermanentMintRecovery, error) {
				if requested != request {
					return PermanentMintRecovery{}, errors.New("crossed original run")
				}
				return PermanentMintRecovery{Sealed: sealed, GrantID: target.GrantID, TeamID: target.Binding.TeamID, Target: proof}, nil
			}
			b, err = NewBroker(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wire := ControlRequest{Op: OpPermanentReceiver, PermanentRun: &request, CloseUnadmitted: true}
			reply := b.Handle(t.Context(), wire)
			if !reply.OK || reply.PermanentReceiver == nil || reply.PermanentReceiver.Status != want ||
				reply.PermanentReceiver.RunID != request.RunID || reply.PermanentReceiver.GrantID != target.GrantID {
				t.Fatalf("exact retirement fence: %+v", reply)
			}
			b, err = NewBroker(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.RegisterExclusive(reg); err == nil {
				t.Fatal("delayed full registration crossed the retained run fence")
			}
			if _, exists := b.instanceRunner(reg.Home); exists {
				t.Fatal("a fenced run started a child")
			}
			if got, err := b.RecoverPermanentReceiver(t.Context(), request); err != nil || got.Status != want || got.GrantID != target.GrantID {
				t.Fatalf("reopened exact fence replay: %+v %v", got, err)
			}
		})
	}
}

func TestPermanentGrantlessRetirementJoinsOnlyCapturedReceiver(t *testing.T) {
	store := permanentTestStore(t)
	reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000061", "00000000-0000-0000-0000-000000000062")
	request := PermanentRecoveryTarget{Home: reg.Home, RunID: reg.Permanent.RunID}
	cfg := permanentBrokerFixture(t, store)
	checked := cfg.AuthorizePermanentReceive
	cfg.AuthorizePermanentReceive = func(ctx context.Context, reg Registration, retiring bool) (PermanentReceive, error) {
		if retiring {
			return PermanentReceive{}, errors.New("the surviving kernel receipt has no grant id")
		}
		return checked(ctx, reg, false)
	}
	cfg.AuthorizePermanentOutcome = func(context.Context, Registration, json.RawMessage) error {
		return errors.New("grant-bearing receipt unavailable")
	}
	cfg.RecoverPermanentMint = func(ctx context.Context, target PermanentRecoveryTarget) (PermanentMintRecovery, error) {
		if target != request {
			return PermanentMintRecovery{}, errors.New("crossed original run")
		}
		proof, err := checked(ctx, reg, false)
		return PermanentMintRecovery{GrantID: reg.Permanent.GrantID, TeamID: reg.ReceiveIdentities[0].TeamID, Target: proof.Target}, err
	}
	b, _ := liveBroker(t, cfg)
	if _, err := b.RegisterExclusive(reg); err != nil {
		t.Fatal(err)
	}
	waitForInstance(t, b, reg.Home, func(status InstanceStatus) bool { return status.ChannelCore.Running })
	var captured *ManagedReceiver
	waitFor(t, "the exact existing receiver", func() bool {
		got, err := b.RecoverPermanentReceiver(t.Context(), request)
		if err != nil || (got.Status != "pending" && got.Status != "ready") {
			t.Fatalf("registration-first reported an invalid retirement result: %+v %v", got, err)
		}
		captured = got.Receiver
		return captured != nil
	})
	crossed := *captured
	crossed.Generation++
	if got, err := b.DeregisterManaged(t.Context(), crossed); err == nil || got != nil {
		t.Fatalf("recovered grant authorized a different receiver: %+v %v", got, err)
	}
	stopped, err := b.DeregisterManaged(t.Context(), *captured)
	if err != nil || stopped == nil || !sameManagedReceiver(stopped.Receiver, *captured) {
		t.Fatalf("the captured original receiver did not join: %+v %v", stopped, err)
	}
	reopened, err := NewBroker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reopened.RecoverPermanentReceiver(t.Context(), request)
	if err != nil || got.Status != permanentJoined || got.Joined == nil ||
		!sameManagedReceiver(got.Joined.Receiver, *captured) || !got.Joined.CompletedAt.Equal(stopped.CompletedAt) {
		t.Fatalf("recovering the original run did not replay the exact stop: %+v %v", got, err)
	}
}
