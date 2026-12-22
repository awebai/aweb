package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// A machine the service rents to a person is added at its first boot, with
// nobody at its terminal (aweb-aein.4; docs/design/oats-machine-identity.md
// §3). The exchange is the held person's (machine_add_held.go) with one
// change: in place of the person's approval of the key's fingerprint, the
// machine presents its key once with a one-time secret the service placed on
// it, and the person trusts the service for which key is that machine's. The
// secret fixes the invitation's recipient at that single presentation; the
// request that follows is signed by the recipient key, so it needs nothing
// else, and the same bytes again ask whether the service has signed.

const (
	machineEnrolmentPreparePath = "/api/v1/machine-enrolments/prepare"
	machineEnrolmentIssuePath   = "/api/v1/machine-enrolments/issue"
	// machineEnrolmentMaxBytes bounds the enrolment read from standard input.
	machineEnrolmentMaxBytes = 4096
	// machineEnrolmentLife bounds the whole add, from its first call to the
	// service: the service lets an enrolment live for 30 minutes from the
	// machine's creation (agreed with the service, aweb-aein.4), so past it
	// no answer can add the machine, whatever time the service names.
	machineEnrolmentLife = 30 * time.Minute
)

// machineEnrolment is what a rented machine is given at its first boot: the
// service that rents it, the registry its identity is made at, and the
// one-time secret. Root feeds it on standard input and deletes its file; the
// secret is kept nowhere here, and no error names it.
type machineEnrolment struct {
	service, registry, secret string
}

var (
	// The service's secret is 32 random bytes, base64url without padding.
	machineEnrolmentSecret = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	serviceRefusalCode     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

func readMachineEnrolment(in io.Reader) (machineEnrolment, error) {
	// The refusal says nothing of what was read: it may hold the secret.
	malformed := refuse("enrolment_malformed", "The enrolment on standard input is not what a rented machine is given: one JSON object with service_url, registry_url and secret, and nothing else. Nothing was sent.")
	raw, err := io.ReadAll(io.LimitReader(in, machineEnrolmentMaxBytes+1))
	if err != nil || len(raw) > machineEnrolmentMaxBytes {
		return machineEnrolment{}, malformed
	}
	value, err := strictjson.ParseStrict(raw)
	object, _ := value.(map[string]any)
	if err != nil || len(object) != 3 {
		return machineEnrolment{}, malformed
	}
	serviceURL, _ := object["service_url"].(string)
	registryURL, _ := object["registry_url"].(string)
	secret, _ := object["secret"].(string)
	// The service is named by its origin alone, as the machine's list of
	// acts names it (aweb-aein.5).
	base, origin, err := awid.CanonicalTeamServerURL(serviceURL)
	if err != nil || base != origin {
		return machineEnrolment{}, malformed
	}
	registry, err := awid.CanonicalRegistryServerOrigin(registryURL)
	if err != nil || !machineEnrolmentSecret.MatchString(secret) {
		return machineEnrolment{}, malformed
	}
	return machineEnrolment{service: origin, registry: registry, secret: secret}, nil
}

// postEnrolment posts body to the renting service at url. The service is
// not an aweb server, so nothing is asked of it first.
func postEnrolment(ctx context.Context, url string, body []byte, out any) error {
	return postJSON(ctx, awid.APITimeout(), "machine enrolment", url, body, out, awid.DoNoRedirect)
}

// enrolmentRefused is the refusal of a call the service did not accept. It
// keeps the service's code when that is a plain code, and never the
// service's own text, which may repeat what it was sent.
func enrolmentRefused(err error) error {
	var answered *awid.APIError
	if !errors.As(err, &answered) {
		return refuse("enrolment_unanswered", "The service that rents this machine did not answer its enrolment, so the machine was not added.\nDetail: %v", err)
	}
	code := awid.RefusalCode(err)
	if !serviceRefusalCode.MatchString(code) {
		code = "enrolment_refused"
	}
	return refuse(code, "The service that rents this machine refused its enrolment (%s, HTTP %d), so the machine was not added.", code, answered.StatusCode)
}

// executeEnrolledMachineAdd adds this machine for the person the service
// rents it to, from the enrolment read from in. The machine makes its own
// key and genesis (step 1). It presents them once with the secret, and the
// service's invitation is checked to be for exactly this machine (2); the
// machine requests (3); the service's custody, or the person's own computer,
// signs (4); the machine imports and registers the certificate (5) and reads
// its chain back to the person the invitation named (6).
func executeEnrolledMachineAdd(ctx context.Context, in io.Reader, resolver awid.TXTResolver, poll, life time.Duration) (machineAddOutput, error) {
	enrolment, err := readMachineEnrolment(in)
	if err != nil {
		return machineAddOutput{}, err
	}
	root, err := machineHomePath()
	if err != nil {
		return machineAddOutput{}, err
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err == nil {
		added, err := verifiedMachine(ctx, root, resolver)
		if err != nil {
			return machineAddOutput{}, err
		}
		return rentedBy(added, root, enrolment.service)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return machineAddOutput{}, err
	}
	machineID, machineKey, err := machineIdentity(ctx, root, enrolment.registry, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	machine, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineAddOutput{}, err
	}
	// The machine's own bound: a service that never signs does not hold
	// root's first boot for ever.
	latest := time.Now().Add(life)
	presented, err := json.Marshal(map[string]any{"secret": enrolment.secret, "subject_did_aw": machineID, "subject_did_key": machineKey})
	if err != nil {
		return machineAddOutput{}, err
	}
	var prepared struct {
		Invitation founderauth.MachineInvitation `json:"invitation"`
		Registry   string                        `json:"registry_origin"`
	}
	if err := postEnrolment(ctx, enrolment.service+machineEnrolmentPreparePath, presented, &prepared); err != nil {
		return machineAddOutput{}, enrolmentRefused(err)
	}
	invitation := prepared.Invitation
	if !invitation.For(machineID, machineKey) || !awid.SameRegistryOrigin(prepared.Registry, enrolment.registry) {
		return machineAddOutput{}, refuse("invitation_binding_invalid", "The service returned an invitation for another machine, registry or kind, or an expired one. Nothing was requested, and the machine was not added.")
	}
	_, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.ID, Parent: invitation.Parent.ID, Domain: invitation.Domain, Retain: keptMachineRequest})
	if err != nil {
		return machineAddOutput{}, err
	}
	asked, err := json.Marshal(map[string]any{"request_b64url": base64.RawURLEncoding.EncodeToString(request)})
	if err != nil {
		return machineAddOutput{}, err
	}
	var response []byte
	for response == nil {
		var issue struct {
			State     string `json:"state"`
			ExpiresAt string `json:"expires_at"`
			Response  string `json:"response_b64url"`
		}
		if err := postEnrolment(ctx, enrolment.service+machineEnrolmentIssuePath, asked, &issue); err != nil {
			return machineAddOutput{}, enrolmentRefused(err)
		}
		switch issue.State {
		case "issued":
			if response, err = base64.RawURLEncoding.DecodeString(issue.Response); err != nil || len(response) == 0 {
				return machineAddOutput{}, refuse("enrolment_answer_invalid", "The service's signed answer for this machine is not unpadded base64url, so the machine was not added.")
			}
		case "pending":
			expires, err := time.Parse(time.RFC3339Nano, issue.ExpiresAt)
			if err != nil {
				return machineAddOutput{}, refuse("enrolment_answer_invalid", "The service's answer for this machine names no time by which it signs, so the machine was not added.")
			}
			if !time.Now().Before(expires) {
				return machineAddOutput{}, refuse("request_expired", "The service did not sign for this machine in time, so the machine was not added.")
			}
			if !time.Now().Add(poll).Before(latest) {
				return machineAddOutput{}, refuse("enrolment_timed_out", "The service did not sign for this machine within %s of being asked, which is as long as an enrolment lives, so the machine was not added.", life)
			}
			timer := time.NewTimer(poll)
			select {
			case <-ctx.Done():
				timer.Stop()
				return machineAddOutput{}, refuse("enrolment_pending", "aweb stopped waiting before the service signed for this machine, so the machine was not added.")
			case <-timer.C:
			}
		default:
			return machineAddOutput{}, refuse("enrolment_answer_invalid", "The service answered this machine's request with a state that is neither pending nor issued, so the machine was not added.")
		}
	}
	if _, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: invitation.Domain, Resolver: resolver}); err != nil {
		return machineAddOutput{}, err
	}
	added, err := addedMachine(ctx, root, invitation.Parent.ID, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	added.Status = "added"
	return rentedBy(added, root, enrolment.service)
}

// rentedBy records service, which rents the machine in root, as the one it
// takes its owner's requests from (docs/machine-act.md), once the machine is
// its owner's: before its wake service, which asks, is installed. Nobody has
// been at the machine, so the record names no organisation's directory; one
// already there stays. A machine set to another service is left so, and
// refused: nobody is at it to read a note.
func rentedBy(added machineAddOutput, root, service string) (machineAddOutput, error) {
	record, err := writeActService(root, service, "", false)
	var set *refusal
	if errors.As(err, &set) && set.code == codeActServiceSet {
		if existing, readErr := readActService(root); readErr == nil && existing != nil {
			return machineAddOutput{}, refuse(codeActServiceSet, "This machine is added, and takes its owner's requests from %s. Its enrolment names %s, and an enrolment sets the service only where none is set, so nothing was changed. If %s is the right one, its owner changes it on this machine:\n\n  aweb machine act-service %s --replace", existing.ServiceURL, service, service, service)
		}
	}
	if err != nil {
		return machineAddOutput{}, err
	}
	added.ActService = record.ServiceURL
	return added, nil
}
