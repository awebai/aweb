package main

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The read-only seat-binding preflight of r4 §3: one expected-binding file
// in, the native facts this read verified out, or one refusal. It takes no
// lock and writes nothing. Keys are read only by the existing owners: the
// machine's signing key, to check it is the key its record names; and a
// private team's reader home key, to sign the read of the team's server
// record. This client answers a resolve and the before_create check; the
// input reader refuses every other stage before any read.

type seatBindingSurface struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

type seatBindingResolveOK struct {
	Surface seatBindingSurface `json:"surface"`
	Mode    string             `json:"mode"`
	Binding map[string]any     `json:"binding"`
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
			"as JSON: for a resolve, the binding with the machine's key, read from the\n" +
			"machine's home alone; for a before_create check, the facts one batch of\n" +
			"registry reads verified: the machine directly under the bound person, the\n" +
			"bound team's signed server record, a fresh seat home and the person's\n" +
			"current membership of the team (G5). The stages after create are checked\n" +
			"by the commands that follow it. Nothing is locked or written. The machine's\n" +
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

// executeSeatBindingPreflight answers input: a resolve from the machine's home
// alone, or before_create from the start's one batch of registry reads. Its
// local preconditions are read before any of them.
func executeSeatBindingPreflight(ctx context.Context, input seatBindingInput, resolver awid.TXTResolver) (any, error) {
	b := input.binding
	surface := seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}
	if input.mode == "resolve" {
		machine, err := readBoundMachine(b.Issuer, b.Person)
		if err != nil {
			return nil, err
		}
		binding := maps.Clone(input.expected)
		issuer := maps.Clone(input.expected["issuer"].(map[string]any))
		issuer["did_key"] = machine.self.record.DID
		binding["issuer"] = issuer
		return seatBindingResolveOK{Surface: surface, Mode: "resolve", Binding: binding}, nil
	}
	if err := checkSeatHomeFresh(b.SeatHome); err != nil {
		return nil, err
	}
	machine, member, err := readSeatCreatable(b, *input.membership)
	if err != nil {
		return nil, err
	}
	team, err := checkSeatBindingTeam(ctx, b.Team, resolver)
	if err != nil {
		return nil, err
	}
	read, err := readSeatEvidence(ctx, b, machine.self.chain, machine.subject(), member, resolver)
	if err != nil {
		return nil, err
	}
	machineFacts, err := machine.check(b.Issuer, b.Person, read.status)
	if err != nil {
		return nil, err
	}
	membership, _, err := member.check(b, read)
	if err != nil {
		return nil, err
	}
	return seatBindingCreateCheckOK{
		Surface: surface, Mode: "check", Stage: input.stage, BindingID: b.BindingID,
		Machine: machineFacts, Team: team, SeatHome: "fresh", Membership: membership,
	}, nil
}

// bindingSeat reads, before any network read, the bound seat home as this
// binding's seat: standing, with its guarded create's done record naming the
// binding, the home and seat's key, and the local identity at that key with
// no stable ID, read by the exchange's own identity read and key comparison
// without its lock. A home holding the key but no guarded create's record is
// not this binding's seat.
func bindingSeat(b seatBinding, seat seatBindingSeat) (*standingIdentity, error) {
	home, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || home.State != standinghome.StateStanding {
		return nil, seatBindingMismatch("seat home %s is not a standing identity home", b.SeatHome)
	}
	record, err := readGuardedCreateRecord(home.Root)
	if err != nil {
		return nil, err
	}
	if record == nil || record.State != guardedCreateDone || record.BindingID != b.BindingID || record.SeatHome != home.Root {
		return nil, seatBindingMismatch("seat home %s holds no finished guarded create for binding %s", home.Root, b.BindingID)
	}
	if record.DIDKey != seat.DIDKey {
		return nil, seatBindingMismatch("seat home %s's guarded create made %s, not the seat %s", home.Root, record.DIDKey, seat.DIDKey)
	}
	self, err := loadStandingIdentity(home, nil)
	if err != nil {
		return nil, seatBindingMismatch("seat home %s does not hold a readable identity and key: %v", home.Root, err)
	}
	if self.record.DID != seat.DIDKey || self.record.IdentityScope != awid.IdentityModeLocal || self.record.StableID != "" {
		return nil, seatBindingMismatch("seat home %s does not hold the local identity %s", home.Root, seat.DIDKey)
	}
	return self, nil
}

// checkSeatCreated is the invite's and the approval's local precondition: this binding's
// seat, with no pin and no chain, so nothing has been issued to it.
func checkSeatCreated(b seatBinding, seat seatBindingSeat) error {
	self, err := bindingSeat(b, seat)
	if err != nil {
		return err
	}
	if self.chain != nil {
		return seatBindingMismatch("seat home %s already holds a chain: the seat has been issued", self.home.Root)
	}
	if self.record.RegistryURL != "" {
		return seatBindingMismatch("seat home %s is pinned to %s without a chain", self.home.Root, self.record.RegistryURL)
	}
	return nil
}

// firstAdmissionRegistry refuses a team at another registry than the
// issuer's: a fresh seat is first admitted at its issuer's registry.
func firstAdmissionRegistry(b seatBinding, issuerRegistry, teamRegistry string) error {
	if !awid.SameRegistryOrigin(issuerRegistry, teamRegistry) {
		return seatBindingMismatch("a fresh seat is admitted at its issuer's registry %s, not at team %s's registry %s", issuerRegistry, b.Team.ID, teamRegistry)
	}
	return nil
}

// readSeatCreatable reads what a seat may be made from, with no network read:
// the bound machine in its home and the person's membership at its Ref, the
// seat's first admission being at its team's registry.
func readSeatCreatable(b seatBinding, membership seatBindingRef) (boundMachine, boundMembership, error) {
	machine, err := readBoundMachine(b.Issuer, b.Person)
	if err != nil {
		return boundMachine{}, boundMembership{}, err
	}
	if err := firstAdmissionRegistry(b, b.Issuer.RegistryURL, b.Team.RegistryURL); err != nil {
		return boundMachine{}, boundMembership{}, err
	}
	member, err := readMembership(membership, b)
	if err != nil {
		return boundMachine{}, boundMembership{}, err
	}
	return machine, member, nil
}
