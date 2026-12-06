package main

import (
	"context"
	"encoding/json"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// The read-only seat-binding preflight of r4 §3: one expected-binding file
// in, the native facts this read verified out, or one refusal. It takes no
// lock and writes nothing. Keys are read only by the existing owners: the
// machine's signing key, to check it is the key its record names, and a
// private team's reader home key, to sign the read of the team's server
// record. This client answers a resolve and a
// before_create check; the input reader refuses every other stage before
// any read.

type seatBindingSurface struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

type seatBindingResolveOK struct {
	Surface seatBindingSurface      `json:"surface"`
	Mode    string                  `json:"mode"`
	Binding map[string]any          `json:"binding"`
	Machine seatBindingMachineFacts `json:"machine"`
	Team    seatBindingTeamFacts    `json:"team"`
}

type seatBindingCreateCheckOK struct {
	Surface    seatBindingSurface         `json:"surface"`
	Mode       string                     `json:"mode"`
	Stage      string                     `json:"stage"`
	BindingID  string                     `json:"binding_id"`
	Machine    seatBindingMachineFacts    `json:"machine"`
	Team       seatBindingTeamFacts       `json:"team"`
	SeatHome   string                     `json:"seat_home"`
	Membership seatBindingMembershipFacts `json:"membership"`
}

func newIDSeatBindingCommand() *cobra.Command {
	group := &cobra.Command{
		Use:   "seat-binding",
		Short: "Read a standing seat binding's native facts",
	}
	group.AddCommand(newIDSeatBindingPreflightCmd())
	return group
}

func newIDSeatBindingPreflightCmd() *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Verify an expected seat binding against this machine and its registries, read-only",
		Long: "Read the expected-binding file, a private file of the operator's, and answer\n" +
			"as JSON the facts this read verified: for a resolve, the machine directly\n" +
			"under the bound person and the bound team's signed server record; for a\n" +
			"before_create check, those, a fresh seat home and the person's current\n" +
			"membership of the team (G5). Nothing is locked or written. The machine's\n" +
			"signing key is read to check it is the key its record names, and a private\n" +
			"team's server record is read signed by the reader home's own key.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
				return usage("preflight answers only as JSON: pass --json")
			}
			input, err := readSeatBindingInput(file)
			if err != nil {
				return err
			}
			result, err := executeSeatBindingPreflight(cmd.Context(), input, teamServiceResolver)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(result)
			if err != nil {
				return err
			}
			if len(raw)+1 > seatBindingResultMaxBytes {
				return seatBindingInputRefusal("the result would exceed %d bytes", seatBindingResultMaxBytes)
			}
			_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
			return err
		},
	}
	cmd.Flags().StringVar(&file, "expected-binding-file", "", "The expected-binding file: an absolute, clean path")
	return cmd
}

// executeSeatBindingPreflight reads the facts input asks for. A check's
// local precondition, a fresh seat home, is read before any network read.
func executeSeatBindingPreflight(ctx context.Context, input seatBindingInput, resolver awid.TXTResolver) (any, error) {
	b := input.binding
	surface := seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}
	if input.mode == "check" {
		if err := checkSeatHomeFresh(b.SeatHome); err != nil {
			return nil, err
		}
	}
	machine, err := checkSeatBindingMachine(ctx, b.Issuer, b.Person, resolver)
	if err != nil {
		return nil, err
	}
	team, err := checkSeatBindingTeam(ctx, b.Team, resolver)
	if err != nil {
		return nil, err
	}
	if input.mode == "resolve" {
		binding := make(map[string]any, len(input.expected))
		for member, value := range input.expected {
			binding[member] = value
		}
		issuer := make(map[string]any)
		for member, value := range input.expected["issuer"].(map[string]any) {
			issuer[member] = value
		}
		issuer["did_key"] = machine.DIDKey
		binding["issuer"] = issuer
		return seatBindingResolveOK{Surface: surface, Mode: "resolve", Binding: binding, Machine: machine, Team: team}, nil
	}
	membership, err := checkSeatBindingCreatable(ctx, b, machine, team, *input.membership, resolver)
	if err != nil {
		return nil, err
	}
	return seatBindingCreateCheckOK{
		Surface: surface, Mode: "check", Stage: input.stage, BindingID: b.BindingID,
		Machine: machine, Team: team, SeatHome: "fresh", Membership: membership,
	}, nil
}

// checkSeatBindingCreatable is before_create's check beyond the seat home and
// the verified machine and team: that the seat's first admission is at the
// team's registry, and the person's current membership.
func checkSeatBindingCreatable(ctx context.Context, b seatBinding, machine seatBindingMachineFacts, team seatBindingTeamFacts, membership seatBindingRef, resolver awid.TXTResolver) (seatBindingMembershipFacts, error) {
	// A fresh seat is first admitted at its issuer's registry (seat-binding
	// r4 §2.1): a team at another registry is a known split, refused before
	// the membership is read, though resolve reports both facts.
	if !awid.SameRegistryOrigin(machine.RegistryURL, team.RegistryURL) {
		return seatBindingMembershipFacts{}, seatBindingMismatch("a fresh seat is admitted at its issuer's registry %s, not at team %s's registry %s", machine.RegistryURL, team.ID, team.RegistryURL)
	}
	facts, _, err := checkSeatBindingMembership(ctx, membership, b, resolver)
	return facts, err
}
