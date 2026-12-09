package main

import (
	"context"
	"encoding/json"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The read-only seat-binding preflight of r4 §3: one expected-binding file
// in, the native facts this read verified out, or one refusal. It takes no
// lock and writes nothing. Keys are read only by the existing owners: the
// machine's signing key, to check it is the key its record names; for a
// before_issue or before_admission check, the seat home's signing key, to
// check it is the key its identity names; and a private team's reader home
// key, to sign the read of the team's server record. This client answers a resolve and the before_create, before_issue
// and before_admission checks; the input reader refuses every other stage
// before any read.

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

type seatBindingIssueCheckOK struct {
	Surface    seatBindingSurface         `json:"surface"`
	Mode       string                     `json:"mode"`
	Stage      string                     `json:"stage"`
	BindingID  string                     `json:"binding_id"`
	Machine    seatBindingMachineFacts    `json:"machine"`
	Team       seatBindingTeamFacts       `json:"team"`
	Seat       guardedCreateSeat          `json:"seat"`
	Membership seatBindingMembershipFacts `json:"membership"`
}

type seatBindingAdmissionCheckOK struct {
	Surface    seatBindingSurface         `json:"surface"`
	Mode       string                     `json:"mode"`
	Stage      string                     `json:"stage"`
	BindingID  string                     `json:"binding_id"`
	Machine    seatBindingMachineFacts    `json:"machine"`
	Team       seatBindingTeamFacts       `json:"team"`
	Seat       seatBindingSeatFacts       `json:"seat"`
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
			"membership of the team (G5); for a before_issue check, those, with the\n" +
			"seat home holding the key its guarded create made and nothing issued yet;\n" +
			"for a before_admission check, those, with the seat issued by the machine.\n" +
			"Nothing is locked or written. The machine's\n" +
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
// local precondition, a fresh seat home, a created seat or an issued one, is
// read before any network read.
func executeSeatBindingPreflight(ctx context.Context, input seatBindingInput, resolver awid.TXTResolver) (any, error) {
	b := input.binding
	surface := seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}
	switch {
	case input.stage == "before_create":
		if err := checkSeatHomeFresh(b.SeatHome); err != nil {
			return nil, err
		}
	case input.stage == "before_issue":
		if err := checkSeatCreated(b, *input.seat); err != nil {
			return nil, err
		}
	}
	var issued issuedSeat
	if input.stage == "before_admission" || input.stage == "before_activation" {
		var err error
		if issued, err = readIssuedSeat(b, *input.seat); err != nil {
			return nil, err
		}
	}
	if input.stage == "before_activation" {
		if err := readActivation(b, *input.seat, *input.admission); err != nil {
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
	if input.stage == "before_activation" {
		if !awid.SameRegistryOrigin(machine.RegistryURL, team.RegistryURL) {
			return nil, seatBindingMismatch("the seat is admitted at its issuer's registry %s, not at team %s's registry %s", machine.RegistryURL, team.ID, team.RegistryURL)
		}
		seat, err := checkIssuedSeat(ctx, b, issued, resolver)
		if err != nil {
			return nil, err
		}
		if err := checkActivationCertificate(ctx, b, issued, *input.admission, resolver); err != nil {
			return nil, err
		}
		return seatBindingActivationCheckOK{
			Surface: surface, Mode: "check", Stage: input.stage, BindingID: b.BindingID, Machine: machine, Team: team, Seat: seat,
			Admission: seatBindingActivationFacts{CertificateID: input.admission.CertificateID, CertificateSHA256: input.admission.CertificateSHA256, Verified: true},
		}, nil
	}
	membership, err := checkSeatBindingCreatable(ctx, b, machine, team, *input.membership, resolver)
	if err != nil {
		return nil, err
	}
	if input.stage == "before_admission" {
		seat, err := checkIssuedSeat(ctx, b, issued, resolver)
		if err != nil {
			return nil, err
		}
		return seatBindingAdmissionCheckOK{
			Surface: surface, Mode: "check", Stage: input.stage, BindingID: b.BindingID,
			Machine: machine, Team: team, Seat: seat, Membership: membership,
		}, nil
	}
	if input.stage == "before_issue" {
		return seatBindingIssueCheckOK{
			Surface: surface, Mode: "check", Stage: input.stage, BindingID: b.BindingID,
			Machine: machine, Team: team, Seat: guardedCreateSeat{DIDKey: input.seat.DIDKey}, Membership: membership,
		}, nil
	}
	return seatBindingCreateCheckOK{
		Surface: surface, Mode: "check", Stage: input.stage, BindingID: b.BindingID,
		Machine: machine, Team: team, SeatHome: "fresh", Membership: membership,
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

// checkSeatCreated is before_issue's local precondition: this binding's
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

// checkSeatBindingCreatable is before_create's check beyond the seat home and
// the verified machine and team: that the seat's first admission is at the
// team's registry, and the person's current membership.
func checkSeatBindingCreatable(ctx context.Context, b seatBinding, machine seatBindingMachineFacts, team seatBindingTeamFacts, membership seatBindingRef, resolver awid.TXTResolver) (seatBindingMembershipFacts, error) {
	// A fresh seat is first admitted at its issuer's registry (seat-binding
	// r4 §2.1): a team at another registry is a known split, refused before
	// the membership is read, though resolve reports both facts.
	if err := firstAdmissionRegistry(b, machine.RegistryURL, team.RegistryURL); err != nil {
		return seatBindingMembershipFacts{}, err
	}
	facts, _, err := checkSeatBindingMembership(ctx, membership, b, resolver)
	return facts, err
}
