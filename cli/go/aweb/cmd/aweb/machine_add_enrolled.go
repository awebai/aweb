package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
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

// The service's secret is 32 random bytes, base64url without padding.
var machineEnrolmentSecret = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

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
	// Its host is a DNS name, or this machine itself: the secret goes there.
	named, err := url.Parse(origin)
	if err != nil {
		return machineEnrolment{}, malformed
	}
	if address := net.ParseIP(named.Hostname()); !awid.IDCertificateDomain(named.Hostname()) && (address == nil || !address.IsLoopback()) {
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

// enrolmentRefused is the refusal of a call the service did not accept.
// Nothing that came from the other end is repeated: not the service's text,
// not its code, which is written in the same letters as a secret, and not
// the transport's error, which can quote what a peer wrote in place of
// HTTP. The service's own record, and the machine's network, say why.
func enrolmentRefused(err error) error {
	var answered *awid.APIError
	if errors.As(err, &answered) {
		return refuse("enrolment_refused", "The service that rents this machine refused its enrolment (HTTP %d), so the machine was not added.", answered.StatusCode)
	}
	var unreached *url.Error
	if errors.As(err, &unreached) {
		return refuse("enrolment_unanswered", "The service that rents this machine could not be reached, or what answered there was not a web service, so the machine was not added.")
	}
	return refuse("enrolment_answer_invalid", "The service that rents this machine answered its enrolment with what is not the agreed answer, so the machine was not added.")
}

// executeEnrolledMachineAdd adds this machine for the person the service
// rents it to, from the enrolment read from in. The machine makes its own
// key and genesis (step 1). It presents them once with the secret, and the
// service's invitation is checked to be for exactly this machine (2); the
// machine requests (3); the service's custody, or the person's own computer,
// signs (4); the machine imports and registers the certificate (5) and reads
// its chain back to the person the invitation named (6).
//
// reports is the person's yes to this machine reporting its agents, which the
// page that rents it asked for. It is kept once the service has signed and
// before the machine counts as added: an enrolment that fails leaves no yes to
// whoever adds the machine later, and one that finds it added keeps none.
func executeEnrolledMachineAdd(ctx context.Context, in io.Reader, resolver awid.TXTResolver, reports bool, poll, life time.Duration) (machineAddOutput, error) {
	enrolment, err := readMachineEnrolment(in)
	if err != nil {
		return machineAddOutput{}, err
	}
	root, err := machineHomePath()
	if err != nil {
		return machineAddOutput{}, err
	}
	if identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml")); err == nil {
		if !awid.SameRegistryOrigin(enrolment.registry, identity.RegistryURL) {
			return machineAddOutput{}, refuse("machine_registry", "This machine's ID is registered at %s, and its enrolment names the registry %s, so the enrolment is not this machine's. Nothing was sent or changed.", identity.RegistryURL, enrolment.registry)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return machineAddOutput{}, err
	}
	// An installed chain says the machine is somebody's, not that this
	// enrolment made it so. What a run knows its own earlier run by is the
	// record of the renting service, which is written before the secret is
	// presented: with that record it is added already, and without it the
	// machine was added some other way, and the enrolment is not used.
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err == nil {
		record, err := readActService(root)
		if err != nil {
			return machineAddOutput{}, err
		}
		if record == nil {
			return machineAddOutput{}, refuse("machine_added_otherwise", "This machine is added already, and not by an enrolment: it has no record of a service that rents it. The enrolment was not used, and nothing was sent or changed.")
		}
		if record.ServiceURL != enrolment.service {
			return machineAddOutput{}, rentedElsewhere(record.ServiceURL, enrolment.service)
		}
		added, err := verifiedMachine(ctx, root, resolver)
		if err != nil {
			return machineAddOutput{}, err
		}
		added.ActService = record.ServiceURL
		return added, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return machineAddOutput{}, err
	}
	machineID, machineKey, err := machineIdentity(ctx, root, enrolment.registry, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	if err := rentedBy(root, enrolment.service); err != nil {
		return machineAddOutput{}, err
	}
	machine, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineAddOutput{}, err
	}
	// The machine's own bound on the whole exchange with the service, a call
	// it holds open included: a service that never signs does not hold
	// root's first boot for ever, and an answer that comes after is not used.
	latest := time.Now().Add(life)
	asking, done := context.WithDeadline(ctx, latest)
	defer done()
	timedOut := refuse("enrolment_timed_out", "The service did not sign for this machine within %s of being asked, which is as long as an enrolment lives, so the machine was not added.", life)
	unaccepted := func(err error) error {
		if !time.Now().Before(latest) {
			return timedOut
		}
		return enrolmentRefused(err)
	}
	presented, err := json.Marshal(map[string]any{"secret": enrolment.secret, "subject_did_aw": machineID, "subject_did_key": machineKey})
	if err != nil {
		return machineAddOutput{}, err
	}
	var prepared struct {
		Invitation founderauth.MachineInvitation `json:"invitation"`
		Registry   string                        `json:"registry_origin"`
	}
	if err := postEnrolment(asking, enrolment.service+machineEnrolmentPreparePath, presented, &prepared); err != nil {
		return machineAddOutput{}, unaccepted(err)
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
		if err := postEnrolment(asking, enrolment.service+machineEnrolmentIssuePath, asked, &issue); err != nil {
			return machineAddOutput{}, unaccepted(err)
		}
		if !time.Now().Before(latest) {
			return machineAddOutput{}, timedOut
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
				return machineAddOutput{}, timedOut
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
	if reports {
		if err := chooseReportAgents(true); err != nil {
			return machineAddOutput{}, err
		}
	}
	if _, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: invitation.Domain, Resolver: resolver}); err != nil {
		if reports {
			err = errors.Join(err, chooseReportAgents(false))
		}
		return machineAddOutput{}, err
	}
	added, err := addedMachine(ctx, root, invitation.Parent.ID, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	added.Status, added.ActService = "added", enrolment.service
	return added, nil
}

// rentedBy records service, which rents the machine in root, as the one it
// takes its owner's requests from (docs/machine-act.md), with aweb-aein.5's
// one writer. It is written before the secret is presented, so that a later
// run knows this enrolment by it; the machine asks nobody until it is added
// and its wake service installed. Nobody has been at the machine, so the
// record names no organisation's directory; one already there stays. A
// machine set to another service is left so, and refused.
func rentedBy(root, service string) error {
	_, err := writeActService(root, service, "", false)
	var set *refusal
	if errors.As(err, &set) && set.code == codeActServiceSet {
		if existing, readErr := readActService(root); readErr == nil && existing != nil {
			return rentedElsewhere(existing.ServiceURL, service)
		}
	}
	return err
}

// rentedElsewhere refuses an enrolment that names service to a machine set
// to take its owner's requests from recorded. Nobody is at the machine, so
// it says what its owner would run there.
func rentedElsewhere(recorded, service string) error {
	return refuse(codeActServiceSet, "This machine takes its owner's requests from %s. Its enrolment names %s, and an enrolment sets the service only where none is set, so it was not used: nothing was sent or changed. If %s is the right one, its owner changes it on this machine:\n\n  aweb machine act-service %s --replace", recorded, service, service, service)
}
