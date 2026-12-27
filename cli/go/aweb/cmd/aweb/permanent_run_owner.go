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

// permanentCustody is the machine's custody of the resident. It calls commit
// while it holds the resident's and the team's service, after proving the live
// endpoint and before returning it.
type permanentCustody func(ctx context.Context, home standinghome.Home, signed standinghome.SignedService,
	run permanentRunRequest, commit func(socket, serviceID string) error) (socket, serviceID string, err error)

// openPermanentOwner is the person in use on this machine as the owner of its
// permanent agents, for one operation. homeOf is where an agent has its home.
// Nothing here depends on who called the command: a schedule's start has
// nobody in front, and passes the same checks as a person's.
func openPermanentOwner(ctx context.Context, operation string, homeOf func(did string) (standinghome.Home, error), custody permanentCustody) (permanentRunOwner, error) {
	actor, err := personlocal.Selected()
	if err != nil {
		return permanentRunOwner{}, err
	}
	return openPermanentOwnerOf(ctx, operation, ownerInUse{actor: actor,
		check: func() error {
			current, err := personlocal.Selected()
			if err != nil {
				return err
			}
			if current != actor {
				return refuse("permanent_owner_mismatch", "The selected person changed during this permanent run operation.")
			}
			return nil
		},
		retain: func(action string, effect func() error) error {
			return retainSelectedActor(actor, action, effect)
		},
	}, homeOf, custody)
}

// ownerInUse is the person whom an operation is for: check refuses once they
// are not, and retain runs an effect while they are.
type ownerInUse struct {
	actor  personlocal.Selection
	check  func() error
	retain func(action string, effect func() error) error
}

// openPermanentOwnerOf is openPermanentOwner for the person given: whoever is
// in use here, or, in the background service, who added this computer.
func openPermanentOwnerOf(ctx context.Context, operation string, in ownerInUse, homeOf func(did string) (standinghome.Home, error), custody permanentCustody) (permanentRunOwner, error) {
	actor, checkActor := in.actor, in.check
	resolver := &awid.NetTXTResolver{}
	if operation == "start" {
		if custody == nil {
			return permanentRunOwner{}, refuse("permanent_custody_unavailable", "This aweb has no resident custody beside it, so it starts no permanent agent.")
		}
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
		resolver: resolver, actorDID: actor.ID, custody: custody, confirmActor: checkActor,
		retainActor: in.retain,
		lookup: func(resident, team string) (permanentResidentSelection, error) {
			home, err := homeOf(resident)
			if err != nil {
				return permanentResidentSelection{}, err
			}
			if err := localcustody.Check(home.Root, true); err != nil {
				return permanentResidentSelection{}, err
			}
			key := permanentResidentKey{identity: resident, team: team}
			lookup := func(want permanentResidentKey) (permanentResidentLocator, bool) {
				return permanentResidentLocator{home: home, owner: actor.ID}, want == key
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
				// Prepare and start check this certificate in currentResident.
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
			return permanentResidentSelection{Home: home, OwnerDID: actor.ID, OwnerCertificate: owned}, nil
		},
	}, nil
}

// installedCustody is the custody of this installed pair, or nil when the
// companion is not beside this program.
func installedCustody() permanentCustody {
	self, err := os.Executable()
	if err != nil {
		return nil
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return nil
	}
	info, err := os.Lstat(filepath.Join(filepath.Dir(self), "framework", "aweb-resident-custody"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o100 == 0 {
		return nil
	}
	return attachMachineCustody
}

// ownerMembership is the owner's own certificate of the team that the resident
// signed its service for.
type ownerMembership func(context.Context, standinghome.SignedService) (*awid.TeamCertificate, error)

// openOwnerStanding checks now that actor is current at their registry, and answers how their membership is read.
// A run is signed by its resident alone, so nothing here opens the person's
// key: one whose key their service holds owns a permanent agent like anybody.
func openOwnerStanding(ctx context.Context, actor personlocal.Selection, resolver awid.TXTResolver) (ownerMembership, error) {
	held, err := openHeldSignIn(ctx, actor, resolver)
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
			held, err := openHeldSignIn(ctx, actor, resolver)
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
