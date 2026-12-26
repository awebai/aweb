package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The installed owner calls commit while holding resident/team service
// ownership, after proving the live endpoint and before returning it.
type permanentForegroundCustody func(ctx context.Context, home standinghome.Home, signed standinghome.SignedService,
	run permanentRunRequest, commit func(socket, serviceID string) error) (socket, serviceID string, err error)

// newPermanentForegroundOwner receives the native launcher's deliberate
// resident selection. The launcher keeps it for one verified invocation.
// Reopening the retained person is independent of reopening that home.
func newPermanentForegroundOwner(home standinghome.Home, custody permanentForegroundCustody) (func(context.Context, string) (permanentRunOwner, error), error) {
	if home.Source != standinghome.SourceFlag || home.State != standinghome.StateStanding {
		return nil, refuse("permanent_resident_unavailable", "Select the permanent resident's own standing home explicitly.")
	}
	actor, err := personlocal.Selected()
	if err != nil {
		return nil, err
	}
	checkActor := func() error {
		current, err := personlocal.Selected()
		if err != nil {
			return err
		}
		if current != actor {
			return refuse("permanent_owner_mismatch", "The selected person changed during this permanent run invocation.")
		}
		return nil
	}
	resolver := &awid.NetTXTResolver{}
	return func(ctx context.Context, operation string) (permanentRunOwner, error) {
		switch operation {
		case "prepare", "mint":
			if custody == nil {
				return permanentRunOwner{}, refuse("permanent_custody_unavailable", "The native owner has no verified resident custody provider.")
			}
		case "release":
		default:
			return permanentRunOwner{}, usage("unknown permanent run operation")
		}
		if err := checkActor(); err != nil {
			return permanentRunOwner{}, err
		}
		currentHome, err := standinghome.Resolve("", &home.Root)
		if err != nil {
			return permanentRunOwner{}, err
		}
		if currentHome != home {
			return permanentRunOwner{}, refuse("permanent_resident_unavailable", "The selected resident's standing home is no longer available.")
		}
		if err := localcustody.Check(home.Root, true); err != nil {
			return permanentRunOwner{}, err
		}
		if operation == "prepare" {
			if err := checkOwnersMachine(ctx, actor, resolver); err != nil {
				return permanentRunOwner{}, err
			}
		}
		membership, err := openOwnerStanding(ctx, actor, resolver)
		if err != nil {
			return permanentRunOwner{}, err
		}
		if err := checkActor(); err != nil {
			return permanentRunOwner{}, err
		}
		return permanentRunOwner{
			resolver: resolver, actorDID: actor.ID, foregroundCustody: custody, confirmActor: checkActor,
			retainActor: func(action string, effect func() error) error {
				return retainSelectedActor(actor, action, effect)
			},
			lookup: func(resident, team string) (permanentResidentSelection, error) {
				key := permanentResidentKey{identity: resident, team: team}
				lookup := func(want permanentResidentKey) (permanentResidentLocator, bool) {
					return permanentResidentLocator{home: currentHome, owner: actor.ID}, want == key
				}
				signed, err := resolvePermanentResident(ctx, lookup, key, actor.ID, resolver)
				if err != nil {
					return permanentResidentSelection{}, err
				}
				owned, err := membership(ctx, signed)
				if err != nil {
					return permanentResidentSelection{}, err
				}
				if operation == "release" {
					// Prepare and mint check this certificate in currentResident.
					registry := awid.NewAWIDRegistryClient(nil, resolver)
					if err := registry.TrustRegistryOrigin(signed.Registry); err != nil {
						return permanentResidentSelection{}, err
					}
					check := awid.CurrentTeamCertificateCheck{RegistryURL: signed.Registry, Certificate: owned}
					if err := registry.CheckCurrentTeamCertificate(ctx, check); err != nil {
						return permanentResidentSelection{}, fmt.Errorf("verify the selected person's current membership: %w", err)
					}
				}
				if err := checkActor(); err != nil {
					return permanentResidentSelection{}, err
				}
				return permanentResidentSelection{Home: currentHome, OwnerDID: actor.ID, OwnerCertificate: owned}, nil
			},
		}, nil
	}, nil
}

// ownerMembership is the owner's own certificate of the team that the resident
// signed its service for.
type ownerMembership func(context.Context, standinghome.SignedService) (*awid.TeamCertificate, error)

// openOwnerStanding checks now that actor, the person in use on this machine,
// is current at their registry, and answers how their membership is read.
// A run is signed by its resident alone, so nothing here opens the person's
// key: one whose key their service holds owns a permanent agent like anybody.
func openOwnerStanding(ctx context.Context, actor personlocal.Selection, resolver awid.TXTResolver) (ownerMembership, error) {
	held, _, err := heldSignIn(ctx, actor.ID, actor.Domain, resolver)
	if err != nil {
		return nil, heldRefusal(err)
	}
	if held != nil {
		held.Close()
		if _, err := resolveInvitedPerson(ctx, resolver, actor.ID, actor.Domain, actor.Registry); err != nil {
			return nil, err
		}
		return func(ctx context.Context, signed standinghome.SignedService) (*awid.TeamCertificate, error) {
			// Open only while it is read: the machine's custody reads it too.
			held, _, err := heldSignIn(ctx, actor.ID, actor.Domain, resolver)
			if err != nil {
				return nil, heldRefusal(err)
			}
			if held == nil {
				return nil, refuse("permanent_owner_mismatch", "The selected person changed during this permanent run invocation.")
			}
			defer held.Close()
			certificate, _, err := held.CurrentMembership(ctx, signed.Registry, signed.Team)
			return certificate, heldRefusal(err)
		}, nil
	}
	person, err := loadHumanParent(actor.Domain, actor.ID)
	if err != nil {
		return nil, err
	}
	if !awid.SameRegistryOrigin(person.record.RegistryURL, actor.Registry) {
		return nil, refuse("permanent_owner_mismatch", "The selected person and their registered local record differ.")
	}
	if err := checkPersonCurrent(ctx, resolver, actor.Domain, actor.Registry, person); err != nil {
		return nil, err
	}
	return func(_ context.Context, signed standinghome.SignedService) (*awid.TeamCertificate, error) {
		member, err := readPersonMembership(person, signed.Team)
		if err != nil {
			return nil, err
		}
		if !awid.SameRegistryOrigin(member.pin, signed.Registry) {
			return nil, refuse("permanent_owner_membership_mismatch", "The person and resident memberships pin different team registries.")
		}
		return member.cert, nil
	}, nil
}

// checkOwnersMachine requires that actor added this machine: in this version
// a permanent agent runs only on a machine of its owner's.
func checkOwnersMachine(ctx context.Context, actor personlocal.Selection, resolver awid.TXTResolver) error {
	root, err := machineHomePath()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
		return refuse("machine_not_added", "A permanent agent runs on a machine that its owner added, and this one has not been added yet: run aweb machine add.")
	} else if err != nil {
		return err
	}
	_, err = addedMachine(ctx, root, actor.ID, resolver)
	return err
}

// retainSelectedActor holds the selection for one local effect. A lost
// selection keeps its refusal code and names the effect that did not happen;
// the generic cause is dropped so its export wording does not follow.
func retainSelectedActor(actor personlocal.Selection, action string, effect func() error) error {
	err := personlocal.WithRetainedSelection(actor, effect)
	var selection *personlocal.SelectionError
	if errors.As(err, &selection) && selection.Code == "selected_person_mismatch" {
		return &personlocal.SelectionError{
			Code: selection.Code, Message: "The selected person changed before " + action + ".",
		}
	}
	return err
}
