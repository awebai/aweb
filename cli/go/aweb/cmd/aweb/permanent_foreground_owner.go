package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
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
		signer, err := founderauth.OpenSelectedPerson(ctx, actor.ID, actor.Domain)
		if err != nil {
			return permanentRunOwner{}, err
		}
		defer signer.Close()
		person, err := loadHumanParent(actor.Domain, actor.ID)
		if err != nil {
			return permanentRunOwner{}, err
		}
		if signer.DIDKey != person.record.DIDKey || filepath.Clean(signer.RecordDir) != filepath.Clean(person.dir) ||
			!awid.SameRegistryOrigin(person.record.RegistryURL, signer.Registry) ||
			!awid.SameRegistryOrigin(actor.Registry, signer.Registry) {
			return permanentRunOwner{}, refuse("permanent_owner_mismatch", "The selected person's custody and registered local record differ.")
		}
		if err := checkPersonCurrent(ctx, resolver, actor.Domain, signer.Registry, person); err != nil {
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
				member, err := readPersonMembership(person, signed.Team)
				if err != nil {
					return permanentResidentSelection{}, err
				}
				if !awid.SameRegistryOrigin(member.pin, signed.Registry) {
					return permanentResidentSelection{}, refuse("permanent_owner_membership_mismatch", "The person and resident memberships pin different team registries.")
				}
				if operation == "release" {
					// Prepare and mint check this certificate in currentResident.
					registry := awid.NewAWIDRegistryClient(nil, resolver)
					if err := registry.TrustRegistryOrigin(signed.Registry); err != nil {
						return permanentResidentSelection{}, err
					}
					check := awid.CurrentTeamCertificateCheck{RegistryURL: signed.Registry, Certificate: member.cert}
					if err := registry.CheckCurrentTeamCertificate(ctx, check); err != nil {
						return permanentResidentSelection{}, fmt.Errorf("verify the selected person's current membership: %w", err)
					}
				}
				if err := checkActor(); err != nil {
					return permanentResidentSelection{}, err
				}
				return permanentResidentSelection{Home: currentHome, OwnerDID: actor.ID, OwnerCertificate: member.cert}, nil
			},
		}, nil
	}, nil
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
