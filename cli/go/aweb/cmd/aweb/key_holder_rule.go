package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// A team admission request asks the holder of a team's key to admit an agent.
// The machine that runs the agent signs it: its person is in the team, and
// the agents it runs are theirs. The holder answers it as a founder home
// answers a hand-off, with nobody asked.

const (
	// teamAdmissionRequestType opens the bytes a machine signs, so that they
	// read as no other statement of its key.
	teamAdmissionRequestType = "aweb.team-admission-request/1\n"
	// teamAdmissionRequestLife is how long after it was made a request may
	// be admitted.
	teamAdmissionRequestLife = 60 * time.Second
	// maxTeamAdmissionRequestBytes bounds a signed request.
	maxTeamAdmissionRequestBytes = seatBindingHandoffAdmitMaxBytes
)

// Refusals of a team admission request beside the guarded admission's own.
const (
	codePersonMustAdmit      = "person_must_admit"
	codeTeamNotPublished     = "team_not_published"
	codeAgentAdmittedAlready = "agent_admitted_already"
	codeAdmissionNotCurrent  = "admission_not_current"
)

// teamAdmissionRequest is a machine's request, its signature checked, as the
// guarded admission of the agent it names.
type teamAdmissionRequest struct {
	effect     seatBindingEffect
	teamDIDKey string
	ends       time.Time
	text       string
	madeAt     string
	endsAt     string
	// digest is the sha256 of the signed request's exact bytes.
	digest string
}

// signTeamAdmissionRequest is machine's request, made at now, that the holder
// of effect's team's key admit effect's agent.
func signTeamAdmissionRequest(effect seatBindingEffect, teamDIDKey string, machine ed25519.PrivateKey, now time.Time) ([]byte, error) {
	request, err := teamAdmissionRequestText(effect, teamDIDKey, now.UTC().Format(time.RFC3339), now.Add(teamAdmissionRequestLife).UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	signed, err := awid.CanonicalJSONValue(map[string]any{"request": request, "signature": signaturewire.SignStd(machine, []byte(teamAdmissionRequestType+request))})
	return []byte(signed), err
}

func teamAdmissionRequestText(effect seatBindingEffect, teamDIDKey, madeAt, endsAt string) (string, error) {
	b := effect.binding
	chain, err := awid.EncodeIDChainHeader(effect.evidence.seatChain)
	if err != nil {
		return "", err
	}
	return awid.CanonicalJSONValue(map[string]any{
		"made_at": madeAt, "ends_at": endsAt,
		"team":       map[string]any{"namespace": b.Team.Namespace, "name": b.Team.Name, "did_key": teamDIDKey, "registry_url": b.Team.RegistryURL, "server_url": b.Team.APIBase},
		"person":     b.Person,
		"machine":    map[string]any{"id": b.Issuer.ID, "did_key": b.Issuer.DIDKey, "domain": b.Issuer.Domain, "registry_url": b.Issuer.RegistryURL},
		"agent":      map[string]any{"did_key": effect.seat.DIDKey, "name": effect.arguments["name"], "id_chain": chain},
		"membership": base64.StdEncoding.EncodeToString(effect.evidence.membership),
	})
}

// readTeamAdmissionRequest reads a signed request, which must be its machine's
// own, for a life of no more than teamAdmissionRequestLife.
func readTeamAdmissionRequest(signed []byte) (*teamAdmissionRequest, error) {
	if len(signed) > maxTeamAdmissionRequestBytes {
		return nil, seatBindingInputRefusal("the request is larger than %d bytes", maxTeamAdmissionRequestBytes)
	}
	envelope, err := parseSeatBindingObject(signed, "the signed request")
	if err != nil {
		return nil, err
	}
	outer := newSeatBindingFields(envelope, "signed", "request", "signature")
	text := outer.text("request", maxTeamAdmissionRequestBytes)
	encoded := outer.text("signature", 128)
	if outer.err != nil {
		return nil, outer.err
	}
	object, err := parseSeatBindingObject([]byte(text), "the request")
	if err != nil {
		return nil, err
	}
	f := newSeatBindingFields(object, "request", "made_at", "ends_at", "team", "person", "machine", "agent", "membership")
	made, ends := f.text("made_at", 40), f.text("ends_at", 40)
	person := f.registeredID("person")
	membership := f.text("membership", base64.StdEncoding.EncodedLen(membershipHandbackMaxBytes))
	if f.err != nil {
		return nil, f.err
	}
	team, teamDIDKey, err := readRequestTeam(object["team"])
	if err != nil {
		return nil, err
	}
	machine := newSeatBindingFields(object["machine"], "request.machine", "id", "did_key", "domain", "registry_url")
	issuer := seatBindingIssuer{ID: machine.registeredID("id"), DIDKey: machine.didKey("did_key", false), Domain: machine.domain("domain"), RegistryURL: machine.registryURL("registry_url")}
	if machine.err != nil {
		return nil, machine.err
	}
	agent := newSeatBindingFields(object["agent"], "request.agent", "did_key", "name", "id_chain")
	did, alias := agent.didKey("did_key", false), agent.text("name", seatBindingMaxNameBytes)
	if agent.err != nil {
		return nil, agent.err
	}

	key, err := awid.ExtractPublicKey(issuer.DIDKey)
	if err != nil {
		return nil, seatBindingInputRefusal("request.machine.did_key: %v", err)
	}
	signature, err := signaturewire.DecodeStdStrict(encoded)
	if err != nil || !signaturewire.Verify(signaturewire.Proof{
		PublicKey: key,
		Payload:   []byte(teamAdmissionRequestType + text),
		Signature: signature,
	}) {
		return nil, seatBindingMismatch("the request is not signed by the machine it names")
	}
	endsAt, err := requestEnds(made, ends)
	if err != nil {
		return nil, err
	}

	artifact, err := base64.StdEncoding.Strict().DecodeString(membership)
	if err != nil {
		return nil, seatBindingInputRefusal("request.membership is not standard base64")
	}
	artifactSum := sha256.Sum256(artifact)
	ref := seatBindingRef{SHA256: hex.EncodeToString(artifactSum[:])}
	evidence, err := seatBindingEvidenceFrom(map[string]any{"seat_chain": agent.object["id_chain"], "membership": membership}, ref)
	if err != nil {
		return nil, err
	}
	// The admission is the agent's own in its team, so asking again, however
	// often and from whichever start, is asking for the same one.
	admission := sha256.Sum256([]byte(teamAdmissionRequestType + team.ID + "\n" + did))
	id := hex.EncodeToString(admission[:])
	bindingID := fmt.Sprintf("%s-%s-%s-%s-%s", id[:8], id[8:12], id[12:16], id[16:20], id[20:32])
	digest := sha256.Sum256(signed)
	return &teamAdmissionRequest{
		teamDIDKey: teamDIDKey, ends: endsAt, digest: hex.EncodeToString(digest[:]),
		text: text, madeAt: made, endsAt: ends,
		effect: seatBindingEffect{
			operation: "admit", attemptKey: bindingID, intent: id, seat: seatBindingSeat{DIDKey: did}, membership: &ref, evidence: evidence,
			arguments: map[string]any{"team": team.Name, "namespace": team.Namespace, "did": did, "name": alias, "registry_url": team.RegistryURL},
			binding:   seatBinding{BindingID: bindingID, Issuer: issuer, Person: person, Team: team},
		},
	}, nil
}

// readRequestTeam is the team a request names, and its key.
func readRequestTeam(value any) (seatBindingTeam, string, error) {
	team := newSeatBindingFields(value, "request.team", "namespace", "name", "did_key", "registry_url", "server_url")
	namespace, registry := team.domain("namespace"), team.registryURL("registry_url")
	name, teamDIDKey := team.text("name", seatBindingMaxNameBytes), team.didKey("did_key", false)
	server := team.text("server_url", seatBindingMaxURLBytes)
	if team.err == nil {
		if canonical, err := teamName(name); err != nil || canonical != name {
			team.refuse("name", "must be a lowercase team name")
		}
	}
	if team.err != nil {
		return seatBindingTeam{}, "", team.err
	}
	return seatBindingTeam{ID: awid.BuildTeamID(namespace, name), Namespace: namespace, Name: name, RegistryURL: registry, Admission: "handoff", APIBase: server}, teamDIDKey, nil
}

// requestEnds is when a request made at made, and no longer than it may be,
// ends.
func requestEnds(made, ends string) (time.Time, error) {
	madeAt, err := time.Parse(time.RFC3339, made)
	if err != nil {
		return time.Time{}, seatBindingInputRefusal("request.made_at is not a time")
	}
	endsAt, err := time.Parse(time.RFC3339, ends)
	if err != nil || !endsAt.After(madeAt) || endsAt.Sub(madeAt) > teamAdmissionRequestLife {
		return time.Time{}, seatBindingInputRefusal("request.ends_at is not within %s of request.made_at", teamAdmissionRequestLife)
	}
	return endsAt, nil
}

// live refuses a request that has ended, or whose end is further off than a
// request made now may have.
func (r *teamAdmissionRequest) live() error { return requestLive(r.ends) }

func requestLive(ends time.Time) error {
	switch left := ends.Sub(seatEvidenceNow()); {
	case left <= 0:
		return fmt.Errorf("the request ended at %s", ends.Format(time.RFC3339))
	case left > teamAdmissionRequestLife:
		return fmt.Errorf("the request, which ends at %s, is dated in the future", ends.Format(time.RFC3339))
	}
	return nil
}

// teamAdmissionAnswer is what a request settles: the agent's certificate, or
// why there will be none.
type teamAdmissionAnswer struct {
	certificate *awid.TeamCertificate
	refused     *refusal
}

// holderFault is why the holder could not decide a request, which is no
// answer to it.
type holderFault struct{ err error }

func (f *holderFault) Error() string { return f.err.Error() }
func (f *holderFault) Unwrap() error { return f.err }

// leftToAnother is why a holder sends no answer about agent: another holder of
// the team's key let it in, and answers. It is no failure.
type leftToAnother struct{ agent string }

func (l *leftToAnother) Error() string {
	return fmt.Sprintf("another key holder let agent %s in; the answer is left to it", l.agent)
}

// heldTeam is a team whose key a founder home holds, as that home knows it.
type heldTeam struct {
	home, id, didKey, registryURL string
}

// mustBe refuses another team than held, as a request names it.
func (held heldTeam) mustBe(team seatBindingTeam, teamDIDKey string) error {
	if team.ID != held.id || teamDIDKey != held.didKey || !awid.SameRegistryOrigin(team.RegistryURL, held.registryURL) {
		return fmt.Errorf("the request is for team %s at %s, not %s as %s holds it", team.ID, team.RegistryURL, held.id, held.home)
	}
	return nil
}

// answerTeamAdmission is the answer of held's home to request. An error
// leaves the request unanswered, to be asked again: it names another team, it
// has ended, or something the decision reads could not be read. Nothing is
// read for another team, and nothing is signed or registered once the request
// has ended.
func answerTeamAdmission(ctx context.Context, held heldTeam, request *teamAdmissionRequest, resolver awid.TXTResolver) (teamAdmissionAnswer, error) {
	return answerTeamAdmissionWith(ctx, held, request, resolver, founderAdmissionKeeper(held.home))
}

func answerTeamAdmissionWith(ctx context.Context, held heldTeam, request *teamAdmissionRequest, resolver awid.TXTResolver, keeper admissionKeeper) (teamAdmissionAnswer, error) {
	team := request.effect.binding.Team
	if err := held.mustBe(team, request.teamDIDKey); err != nil {
		return teamAdmissionAnswer{}, err
	}
	if err := request.live(); err != nil {
		return teamAdmissionAnswer{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, request.ends)
	defer cancel()
	refuseWith := func(err error) (teamAdmissionAnswer, error) {
		var fault *holderFault
		var refused *refusal
		if ctx.Err() != nil || errors.As(err, &fault) || !errors.As(err, &refused) || refused.code == codeSeatBindingUnavailable {
			return teamAdmissionAnswer{}, err
		}
		return teamAdmissionAnswer{refused: refused}, nil
	}
	// Before any key is opened; and again when it signs.
	if err := checkTeamWithoutPowers(ctx, resolver, team); err != nil {
		return refuseWith(err)
	}
	out, err := executeGuardedAdmit(ctx, keyHolderAdmission(ctx, keeper, request, resolver), request.effect, resolver)
	if err != nil {
		return refuseWith(err)
	}
	switch out.Registration {
	case registrationCurrent:
	case registrationUnknown:
		return teamAdmissionAnswer{}, seatBindingUnavailable("the registry has not confirmed %s's certificate", request.effect.seat.DIDKey)
	default:
		return refuseWith(refuse(codeAdmissionNotCurrent, "this agent's certificate in %s is no longer current (%s); start a new agent", team.ID, out.Registration))
	}
	record, err := readAdmissionRecord(held.home, request.effect.binding.BindingID)
	if err != nil {
		return teamAdmissionAnswer{}, err
	}
	cert, err := record.certificate()
	if err != nil {
		return teamAdmissionAnswer{}, err
	}
	return teamAdmissionAnswer{certificate: cert}, nil
}

// keyHolderAdmission applies the same request checks to either holder's keeper.
// A new admission uses the requested team key for an ordinary team and an
// unused agent key and name; an agent that another holder of that key let in is
// left to that holder's answer. Recovery rechecks the request before using the
// keeper's retained certificate.
func keyHolderAdmission(ctx context.Context, keeper admissionKeeper, request *teamAdmissionRequest, resolver awid.TXTResolver) admissionKeeper {
	open, sign := keeper.issuer, keeper.signing
	keeper.checkRecovery = func(ctx context.Context, effect seatBindingEffect, record *admissionRecord, resolver awid.TXTResolver) error {
		// A retained certificate is scoped to the seat and team. The request
		// still has to prove whose agent it is and that the person may admit it.
		membership, readAt, err := keeper.admissible(ctx, effect, resolver)
		if err != nil {
			return err
		}
		if membership.TeamDIDKey != request.teamDIDKey || record.TeamDIDKey != request.teamDIDKey {
			return seatBindingMismatch("the retained admission and current membership are not under the requested team key")
		}
		if err := requireLiveEvidence(readAt); err != nil {
			return err
		}
		return request.live()
	}
	keeper.issuer = func(ctx context.Context, b seatBinding, teamDIDKey string, resolver awid.TXTResolver) (teamMembershipIssuer, func(), error) {
		if teamDIDKey != request.teamDIDKey {
			return teamMembershipIssuer{}, nil, seatBindingMismatch("the request names team %s's key as %s, and the person's membership as %s", b.Team.ID, request.teamDIDKey, teamDIDKey)
		}
		issuer, release, err := open(ctx, b, teamDIDKey, resolver)
		if err != nil {
			return teamMembershipIssuer{}, nil, &holderFault{err}
		}
		return issuer, release, nil
	}
	keeper.signing = func(b seatBinding, issuer teamMembershipIssuer, keep func() error) error {
		return sign(b, issuer, func() error {
			if err := checkTeamWithoutPowers(ctx, resolver, b.Team); err != nil {
				return err
			}
			list := issuer.listMembers
			if list == nil {
				list = func(ctx context.Context) ([]awid.RegistryCertificate, error) {
					return issuer.Registry.ListCertificates(ctx, issuer.RegistryURL, b.Team.Namespace, b.Team.Name, false, issuer.Key)
				}
			}
			certificates, err := list(ctx)
			if err != nil {
				return &holderFault{err}
			}
			// The service keeps the first answer to a request, so a refusal here
			// could end the one that another holder has just granted.
			if letInElsewhere(certificates, request.effect.seat.DIDKey, request.effect.arguments["name"].(string)) {
				return &holderFault{&leftToAnother{agent: request.effect.seat.DIDKey}}
			}
			for _, certificate := range certificates {
				if certificate.MemberDIDKey == request.effect.seat.DIDKey {
					return refuse(codeAgentAdmittedAlready, "team %s already has a certificate of this agent that this key holder did not make; start a new agent", b.Team.ID)
				}
				if name := request.effect.arguments["name"]; certificate.Alias == name && certificate.RevokedAt == "" {
					return refuse(nameTaken, "somebody in %s is already called %s; start the agent under another name", b.Team.ID, name)
				}
			}
			if err := request.live(); err != nil {
				return &holderFault{err}
			}
			return keep()
		})
	}
	return keeper
}

// letInElsewhere is whether certificates, a team's whole list, show agent let
// in under name by another holder of the team's key: agent has a certificate,
// and each one is active and a plain local member's, as this holder would have
// made it. The list tells neither the request that a certificate answers nor
// the key that signed it.
func letInElsewhere(certificates []awid.RegistryCertificate, agent, name string) bool {
	found := false
	for _, certificate := range certificates {
		if certificate.MemberDIDKey != agent {
			continue
		}
		if certificate.RevokedAt != "" || certificate.Alias != name || certificate.IdentityScope != awid.IdentityModeLocal ||
			certificate.MemberDIDAW != "" || certificate.MemberAddress != "" {
			return false
		}
		found = true
	}
	return found
}

// checkTeamWithoutPowers requires team to be one that agents may join with
// nobody asked: its organisation's published record names it, gives it no
// operation, and does not make it the admin team.
func checkTeamWithoutPowers(ctx context.Context, resolver awid.TXTResolver, team seatBindingTeam) error {
	plan, err := readOrgRecord(ctx, resolver, team.Namespace)
	if err != nil {
		return &holderFault{fmt.Errorf("read the record of %s: %w", team.Namespace, err)}
	}
	return teamWithoutPowers(plan, team)
}

// teamWithoutPowers refuses a team that plan's published record gives a power
// over its organisation, or does not name.
func teamWithoutPowers(plan *orgPlan, team seatBindingTeam) error {
	if team.ID == plan.current["admin_team_id"] {
		return refuse(codePersonMustAdmit, "%s runs its organisation, so nobody is let in without a person there to do it", team.ID)
	}
	for _, entry := range plan.current["teams"].([]any) {
		published := entry.(map[string]any)
		if published["team_id"] != team.ID {
			continue
		}
		if len(published["operations"].([]any)) > 0 {
			return refuse(codePersonMustAdmit, "%s has powers over its organisation, so nobody is let in without a person there to do it", team.ID)
		}
		return nil
	}
	return refuse(codeTeamNotPublished, "%s is not in its organisation's record yet: ask somebody in the admin team to run `aweb org apply`", team.ID)
}
