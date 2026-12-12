//go:build permanent_run_fixture && unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"syscall"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

type permanentFixtureOwner struct {
	Version           int                   `json:"version"`
	Zone              string                `json:"zone"`
	ResidentDID       string                `json:"resident_did_aw"`
	TeamID            string                `json:"team_id"`
	OwnerDID          string                `json:"owner_did_aw"`
	StandingHome      string                `json:"standing_home"`
	OwnerCertificate  *awid.TeamCertificate `json:"owner_certificate"`
	CustodySocket     string                `json:"custody_socket"`
	CustodyServiceURL string                `json:"custody_service_url"`
	CustodyServiceID  string                `json:"custody_service_id"`
}

// attachPermanentRunFixture is called only by the disposable binary's runCLI
// path. FD 3 is transferred by the owner host only for the private operation.
// Reading with a section reader leaves the original descriptor offset intact.
func attachPermanentRunFixture(root *cobra.Command, args []string) error {
	if len(args) < 3 || args[0] != "id" || args[1] != "permanent-run" {
		return nil
	}
	file := os.NewFile(3, "owner fixture")
	if file != nil {
		defer file.Close()
	}
	config, err := readPermanentFixtureOwner(file)
	if err != nil {
		return err
	}
	active := args[2] == "mint" || args[2] == "prepare"
	if active && (config.CustodySocket == "" || config.CustodyServiceID == "" || config.CustodyServiceURL == "") {
		return errors.New("the private fixture owner selection has no verified custody endpoint")
	}
	// Cobra supplies its default context when the command executes, after
	// the fixture has been attached.
	owner, err := config.selectedOwner(root.Context, args[2] != "release")
	if err != nil {
		return err
	}
	id, _, err := root.Find([]string{"id"})
	if err != nil {
		return err
	}
	id.AddCommand(newPermanentRunCommand(owner))
	return nil
}

// newPermanentFixtureWakeCheck is used by the disposable broker. Each broker
// process must start with the host's explicitly selected owner descriptor;
// the callback reopens and verifies the selection on each call.
func newPermanentFixtureWakeCheck(file *os.File) (func(context.Context, permanentRunWakeTarget) (standinghome.GrantSeat, error), error) {
	config, err := readPermanentFixtureOwner(file)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, target permanentRunWakeTarget) (standinghome.GrantSeat, error) {
		owner, err := config.selectedOwner(func() context.Context { return ctx }, true)
		if err != nil {
			return standinghome.GrantSeat{}, err
		}
		return owner.checkWakeTarget(ctx, target)
	}, nil
}

func readPermanentFixtureOwner(file *os.File) (permanentFixtureOwner, error) {
	if file == nil {
		return permanentFixtureOwner{}, errors.New("the private fixture owner descriptor is unavailable")
	}
	info, err := file.Stat()
	if err != nil {
		return permanentFixtureOwner{}, errors.New("the private fixture owner descriptor is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		info.Size() <= 0 || info.Size() > seatBindingInputMaxBytes {
		return permanentFixtureOwner{}, errors.New("the private fixture owner descriptor must carry one protected regular file")
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, info.Size()))
	if err != nil {
		return permanentFixtureOwner{}, errors.New("the private fixture owner descriptor could not be read")
	}
	value, err := parseSeatBindingObject(raw, "the private fixture owner selection")
	if err != nil {
		return permanentFixtureOwner{}, err
	}
	if err := closedMembers(value, "the private fixture owner selection", "version", "zone", "resident_did_aw", "team_id",
		"owner_did_aw", "standing_home", "owner_certificate", "custody_socket", "custody_service_id", "custody_service_url"); err != nil {
		return permanentFixtureOwner{}, err
	}
	var config permanentFixtureOwner
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&config); err != nil {
		return permanentFixtureOwner{}, err
	}
	host, _, err := net.SplitHostPort(config.Zone)
	if err != nil || !net.ParseIP(host).IsLoopback() || config.Version != 1 ||
		!awid.RegisteredIDValid(config.ResidentDID) || !awid.RegisteredIDValid(config.OwnerDID) || config.OwnerCertificate == nil {
		return permanentFixtureOwner{}, errors.New("the private fixture owner selection is incomplete")
	}
	return config, nil
}

func (config permanentFixtureOwner) selectedOwner(lookupContext func() context.Context, checkStanding bool) (permanentRunOwner, error) {
	home, err := standinghome.Resolve("", &config.StandingHome)
	if err != nil {
		return permanentRunOwner{}, err
	}
	if home.State != standinghome.StateStanding {
		return permanentRunOwner{}, errors.New("the private fixture has no selected resident standing home")
	}
	resolver := &awid.NetTXTResolver{Resolver: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "udp", config.Zone)
		},
	}}
	key := permanentResidentKey{identity: config.ResidentDID, team: config.TeamID}
	protectedLookup := func(want permanentResidentKey) (permanentResidentLocator, bool) {
		return permanentResidentLocator{home: home, owner: config.OwnerDID}, want == key
	}
	owner := permanentRunOwner{
		resolver: resolver,
		actorDID: config.OwnerDID,
		lookup: func(residentDID, teamID string) (permanentResidentSelection, error) {
			want := permanentResidentKey{identity: residentDID, team: teamID}
			if want != key {
				return permanentResidentSelection{}, errors.New("the protected fixture does not own this resident and team")
			}
			if checkStanding {
				if _, err := resolvePermanentResident(lookupContext(), protectedLookup, want, config.OwnerDID, resolver); err != nil {
					return permanentResidentSelection{}, err
				}
			}
			return permanentResidentSelection{
				Home: home, OwnerDID: config.OwnerDID, OwnerCertificate: config.OwnerCertificate,
				CustodySocket: config.CustodySocket, CustodyServiceID: config.CustodyServiceID, CustodyServiceURL: config.CustodyServiceURL,
			}, nil
		},
	}
	return owner, nil
}

// newPermanentFixtureWakeOutcomeCheck builds the owner check for broker
// outcome replay. The caller supplies the same protected fixture selection as
// for admission. No grant seat or signing key is returned.
func newPermanentFixtureWakeOutcomeCheck(file *os.File) (func(context.Context, permanentRunWakeTarget) error, error) {
	config, err := readPermanentFixtureOwner(file)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, target permanentRunWakeTarget) error {
		owner, err := config.selectedOwner(func() context.Context { return ctx }, true)
		if err != nil {
			return err
		}
		return owner.checkWakeOutcomeReplay(target)
	}, nil
}

// newPermanentFixtureWakeMintReconcile gives the disposable broker access to
// the original protected run for retirement or rollback before a grant ID is
// available in the kernel receipt.
func newPermanentFixtureWakeMintReconcile(file *os.File) (func(context.Context, permanentRunMint) (permanentWakeMintResolution, error), error) {
	config, err := readPermanentFixtureOwner(file)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, req permanentRunMint) (permanentWakeMintResolution, error) {
		owner, err := config.selectedOwner(func() context.Context { return ctx }, true)
		if err != nil {
			return permanentWakeMintResolution{Status: "pending", RunID: req.RunID}, err
		}
		return owner.reconcileWakeMint(ctx, req)
	}, nil
}
