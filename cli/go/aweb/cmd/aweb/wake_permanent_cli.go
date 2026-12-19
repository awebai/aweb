package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/spf13/cobra"
)

func hasPermanentWakeMarker(raw []byte) bool {
	fields, err := wakeReceiptObject(raw)
	return err == nil && fields["permanent_receiver"] != nil
}

func readTaggedWakeRegistration(raw []byte) (wake.Registration, error) {
	var registration wake.Registration
	if len(raw) > permanentWakeRecordLimit {
		return registration, usage("permanent wake registration exceeds the input limit")
	}
	fields, err := wakeReceiptObject(raw)
	if err != nil {
		return registration, err
	}
	if fields["presence_identities"] != nil {
		return registration, usage("permanent wake supports no presence identities")
	}
	if err := checkExactKeys("the private wake registration", raw, registrationKeys); err != nil {
		return registration, err
	}
	ids := map[string]bool{"run_id": true, "grant_id": true}
	if err := checkExactKeys("permanent_receiver", fields["permanent_receiver"], ids); err != nil {
		return registration, err
	}
	var bindings []json.RawMessage
	if err := json.Unmarshal(fields["receive_identities"], &bindings); err != nil || len(bindings) != 1 {
		return registration, usage("permanent wake requires one mail receive binding")
	}
	if err := checkExactKeys("permanent receive binding", bindings[0], receiveIdentityKeys); err != nil {
		return registration, err
	}
	if err := json.Unmarshal(raw, &registration); err != nil {
		return registration, err
	}
	canonical, err := wake.CanonicalHome(registration.Home)
	if err != nil || canonical != registration.Home {
		return registration, usage("permanent wake requires its exact canonical runtime home")
	}
	return registration, registration.ValidatePermanentReceiver()
}

func permanentWakeStore(cmd *cobra.Command, stateDir string) (*wake.Store, error) {
	jsonOutput, _ := cmd.Flags().GetBool("json")
	if stateDir == "" || !jsonOutput {
		return nil, usage("the permanent wake fixture requires explicit --state-dir and --json")
	}
	store, err := wakeStore(stateDir, false)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("permanent wake needs its verified disposable broker running")
	}
	return store, nil
}

func lookupTaggedWake(store *wake.Store, reg wake.Registration, retire bool) (wake.PermanentReceiverResult, error) {
	reply, err := wake.Call(store.SocketPath(), wake.ControlRequest{Op: wake.OpPermanentReceiver, Registration: &reg, CloseUnadmitted: retire})
	if err != nil {
		return wake.PermanentReceiverResult{}, err
	}
	result := reply.PermanentReceiver
	if !reply.OK || result == nil || result.RunID != reg.Permanent.RunID || result.GrantID != reg.Permanent.GrantID {
		return wake.PermanentReceiverResult{}, fmt.Errorf("permanent wake did not confirm the exact receiver: %s", reply.Error)
	}
	return *result, nil
}

func registerTaggedWake(cmd *cobra.Command, stateDir string, raw []byte) error {
	registration, err := readTaggedWakeRegistration(raw)
	if err != nil {
		return err
	}
	store, err := permanentWakeStore(cmd, stateDir)
	if err != nil {
		return err
	}
	registered, err := wake.Call(store.SocketPath(), wake.ControlRequest{Op: wake.OpRegisterExclusive, Registration: &registration})
	if err != nil {
		return err
	}
	if !registered.OK {
		return fmt.Errorf("permanent wake registration refused: %s", registered.Error)
	}

	// This lookup observes readiness only. It can never close admission.
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	interval := time.NewTicker(100 * time.Millisecond)
	defer interval.Stop()
	pending := wake.PermanentReceiverResult{
		Status: "pending", RunID: registration.Permanent.RunID, GrantID: registration.Permanent.GrantID,
	}
	for {
		result, err := lookupTaggedWake(store, registration, false)
		if err != nil {
			return err
		}
		if result.Status == "ready" {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}
		select {
		case <-cmd.Context().Done():
			return cmd.Context().Err()
		case <-deadline.C:
			return json.NewEncoder(cmd.OutOrStdout()).Encode(pending)
		case <-interval.C:
		}
	}
}

func newTaggedPermanentReceiverCommand(stateDir *string, addStateDir func(*cobra.Command)) *cobra.Command {
	var requestFile string
	cmd := &cobra.Command{
		Use: "permanent-receiver", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if requestFile != "-" {
				return usage("the private receiver lookup requires --registration-json -")
			}
			raw, err := readJSONSource(requestFile)
			if err != nil {
				return err
			}
			fields, err := wakeReceiptObject(raw)
			if err != nil {
				return err
			}
			if fields["run_id"] != nil {
				return recoverTaggedPermanentWake(cmd, *stateDir, raw, fields)
			}
			reg, err := readTaggedWakeRegistration(raw)
			if err != nil {
				return err
			}
			store, err := permanentWakeStore(cmd, *stateDir)
			if err != nil {
				return err
			}
			result, err := lookupTaggedWake(store, reg, true)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	cmd.Flags().StringVar(&requestFile, "registration-json", "", "Read the exact private registration from stdin")
	addStateDir(cmd)
	return cmd
}

func recoverTaggedPermanentWake(cmd *cobra.Command, stateDir string, raw []byte, fields map[string]json.RawMessage) error {
	var target wake.PermanentRecoveryTarget
	if len(raw) > permanentWakeRecordLimit || len(fields) != 2 || fields["home"] == nil || fields["run_id"] == nil ||
		json.Unmarshal(raw, &target) != nil || target.Validate() != nil {
		return usage("permanent wake recovery requires only the exact home and original run_id")
	}
	store, err := permanentWakeStore(cmd, stateDir)
	if err != nil {
		return err
	}
	reply, err := wake.Call(store.SocketPath(), wake.ControlRequest{
		Op: wake.OpPermanentReceiver, PermanentRun: &target, CloseUnadmitted: true,
	})
	if err != nil {
		return err
	}
	if !reply.OK || reply.PermanentReceiver == nil || reply.PermanentReceiver.RunID != target.RunID {
		return fmt.Errorf("permanent wake recovery could not confirm the original run: %s", reply.Error)
	}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(reply.PermanentReceiver)
}
