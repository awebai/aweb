package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// An agent leaves a team of an own domain as its machine asked that it join:
// the agent's own key signs the request, and the holder of the team's key
// revokes the certificate it carries.

// teamLeaveRequestType opens the bytes an agent signs to leave a team.
const teamLeaveRequestType = "aweb.team-leave-request/1\n"

// keyHolderLeaves is how long a leave waits for the holder before it says
// so, asking every keyHolderLeaveAsks.
var keyHolderLeaves, keyHolderLeaveAsks = 20 * time.Second, time.Second

// agentLeaveRequest is an agent's request, its signature checked.
type agentLeaveRequest struct {
	team       seatBindingTeam
	teamDIDKey string
	cert       *awid.TeamCertificate
	ends       time.Time
	digest     string
}

// signTeamLeaveRequest is the request of the agent whose key and certificate
// these are, made at now, to leave its team as base serves it.
func signTeamLeaveRequest(cert *awid.TeamCertificate, header, registry, base string, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	domain, name, err := awid.ParseTeamID(cert.Team)
	if err != nil {
		return nil, err
	}
	leave, err := awid.CanonicalJSONValue(map[string]any{
		"made_at": now.UTC().Format(time.RFC3339), "ends_at": now.Add(teamAdmissionRequestLife).UTC().Format(time.RFC3339),
		"team":        map[string]any{"namespace": domain, "name": name, "did_key": cert.TeamDIDKey, "registry_url": registry, "server_url": base},
		"certificate": header,
	})
	if err != nil {
		return nil, err
	}
	signed, err := awid.CanonicalJSONValue(map[string]any{"leave": leave, "signature": signaturewire.SignStd(key, []byte(teamLeaveRequestType+leave))})
	return []byte(signed), err
}

// asksToLeave is whether the request signed is of the kind an agent signs.
func asksToLeave(signed []byte) bool {
	envelope, err := parseSeatBindingObject(signed, "the signed request")
	return err == nil && envelope["leave"] != nil
}

// readTeamLeaveRequest reads a signed request, which must be that of the
// agent whose certificate it carries: a local member of the team it names.
func readTeamLeaveRequest(signed []byte) (*agentLeaveRequest, error) {
	if len(signed) > maxTeamAdmissionRequestBytes {
		return nil, seatBindingInputRefusal("the request is larger than %d bytes", maxTeamAdmissionRequestBytes)
	}
	envelope, err := parseSeatBindingObject(signed, "the signed request")
	if err != nil {
		return nil, err
	}
	outer := newSeatBindingFields(envelope, "signed", "leave", "signature")
	text, encoded := outer.text("leave", maxTeamAdmissionRequestBytes), outer.text("signature", 128)
	if outer.err != nil {
		return nil, outer.err
	}
	object, err := parseSeatBindingObject([]byte(text), "the request")
	if err != nil {
		return nil, err
	}
	f := newSeatBindingFields(object, "request", "made_at", "ends_at", "team", "certificate")
	made, ends := f.text("made_at", 40), f.text("ends_at", 40)
	header := f.text("certificate", membershipHandbackMaxBytes)
	if f.err != nil {
		return nil, f.err
	}
	team, teamDIDKey, err := readRequestTeam(object["team"])
	if err != nil {
		return nil, err
	}
	endsAt, err := requestEnds(made, ends)
	if err != nil {
		return nil, err
	}
	cert, err := awid.DecodeTeamCertificateHeader(header)
	if err != nil {
		return nil, seatBindingInputRefusal("request.certificate: %v", err)
	}
	if err := awid.CheckDecodedTeamCertificate(cert, teamDIDKey); err != nil {
		return nil, seatBindingMismatch("the request's certificate: %v", err)
	}
	if cert.Team != team.ID || cert.IdentityScope != awid.IdentityModeLocal {
		return nil, seatBindingMismatch("the request's certificate is not an agent's in %s", team.ID)
	}
	key, err := awid.ExtractPublicKey(cert.MemberDIDKey)
	if err != nil {
		return nil, seatBindingInputRefusal("request.certificate: %v", err)
	}
	signature, err := signaturewire.DecodeStdStrict(encoded)
	if err != nil || !signaturewire.Verify(signaturewire.Proof{
		PublicKey: key,
		Payload:   []byte(teamLeaveRequestType + text),
		Signature: signature,
	}) {
		return nil, seatBindingMismatch("the request is not signed by the agent whose certificate it carries")
	}
	digest := sha256.Sum256(signed)
	return &agentLeaveRequest{team: team, teamDIDKey: teamDIDKey, cert: cert, ends: endsAt, digest: hex.EncodeToString(digest[:])}, nil
}

// answerTeamLeave is the answer of held's home to request, which it grants:
// any agent may leave. An error leaves it unanswered, to be asked again.
func answerTeamLeave(ctx context.Context, held heldTeam, request *agentLeaveRequest, resolver awid.TXTResolver) (teamAdmissionAnswer, error) {
	if err := held.mustBe(request.team, request.teamDIDKey); err != nil {
		return teamAdmissionAnswer{}, err
	}
	if err := requestLive(request.ends); err != nil {
		return teamAdmissionAnswer{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, request.ends)
	defer cancel()
	_, err := removeTeamMember(ctx, teamRemoveMemberRequest{Team: request.team.Name, Namespace: request.team.Namespace, CertificateID: request.cert.CertificateID, agentLeaving: true},
		founderTeamController(held.home, resolver), resolver)
	return teamAdmissionAnswer{}, err
}

// leaveByKeyHolder has the holder of the team's key take the home's agent off
// the team. It has left once the team's registry says so.
func leaveByKeyHolder(ctx context.Context, home standinghome.Home, request teamLeaveRequest, resolver awid.TXTResolver) (teamRemoveMemberOutput, error) {
	return leaveByKeyHolderAt(ctx, home, request, resolver, "", "")
}

// leaveByKeyHolderAt preserves the pin and member checked by exact workspace
// retirement when that operation uses the existing remote leave request.
func leaveByKeyHolderAt(ctx context.Context, home standinghome.Home, request teamLeaveRequest, resolver awid.TXTResolver, pin, memberDIDKey string) (teamRemoveMemberOutput, error) {
	var none teamRemoveMemberOutput
	name, domain, certificateID := strings.TrimSpace(request.Team), awconfig.NormalizeDomain(request.Namespace), strings.TrimSpace(request.CertificateID)
	if name == "" || domain == "" || certificateID == "" {
		return none, usage("--team, --namespace and --cert-id are required")
	}
	base, origin, err := awid.CanonicalTeamServerURL(strings.TrimSpace(request.Service))
	if err != nil {
		return none, usage("--service: %v", err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return none, err
	}
	did := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	if memberDIDKey != "" && did != memberDIDKey {
		return none, seatBindingMismatch("this home's key changed after workspace cleanup")
	}
	registryURL, err := registrysel.DomainRegistry(ctx, resolver, domain, pin)
	if err != nil {
		return none, seatBindingUnavailable("%v", err)
	}
	if pin != "" && !awid.SameRegistryOrigin(registryURL, pin) {
		return none, seatBindingMismatch("the team's registry changed after workspace cleanup")
	}
	registry, err := registrysel.Client(resolver, registryURL)
	if err != nil {
		return none, err
	}
	out := teamRemoveMemberOutput{Status: "left", TeamID: awid.BuildTeamID(domain, name), CertificateID: certificateID}
	// member is the agent's certificate, none once it is revoked.
	member := func() (*awid.TeamCertificate, string, error) {
		cert, header, err := registry.FetchTeamCertificateHeaderWithSigner(ctx, registryURL, domain, name, certificateID, did, func(payload []byte, _ string) (string, []byte, error) {
			return awid.KeySigner(key)(payload)
		})
		var refused *awid.RegistryError
		if errors.As(err, &refused) && refused.StatusCode == http.StatusConflict && strings.Contains(refused.Detail, "has been revoked") {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", seatBindingUnavailable("read this agent's certificate in %s: %v", out.TeamID, err)
		}
		return cert, header, nil
	}
	cert, header, err := member()
	if err != nil {
		return none, err
	}
	if cert == nil {
		return out, nil
	}
	signed, err := signTeamLeaveRequest(cert, header, registryURL, base, key, seatEvidenceNow())
	if err != nil {
		return none, err
	}
	asked, err := readTeamLeaveRequest(signed)
	if err != nil {
		return none, err
	}
	for until := time.Now().Add(keyHolderLeaves); ; {
		var said teamAdmissionAsked
		asking := askService(ctx, base, signed, &said)
		if asking == nil && said.Answer == nil {
			if time.Now().After(until) {
				return none, &refusal{code: codeKeyHolderWaiting, exit: 1,
					message: "Waiting for " + holdersComputer(said.Holder, domain) + " to take this agent off " + name + ". Retire the agent again when it is on."}
			}
			select {
			case <-ctx.Done():
				return none, ctx.Err()
			case <-time.After(keyHolderLeaveAsks):
			}
			continue
		}
		// Whatever was said, it has left if the registry says so.
		if still, _, err := member(); err != nil {
			return none, err
		} else if still == nil {
			return out, nil
		}
		if asking != nil {
			return none, asking
		}
		if _, err := said.Answer.read(out.TeamID, cert.TeamDIDKey, origin, asked.digest); err != nil {
			return none, err
		}
		return none, seatBindingUnavailable("the registry does not say yet that this agent has left %s", out.TeamID)
	}
}
