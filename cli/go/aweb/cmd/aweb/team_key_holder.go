package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// A team admission request goes to the team's service, which keeps it until
// the holder of the team's key, asking the service in turn, answers it
// (docs/aweb-sot.md, Bootstrap and team metadata).

const (
	teamAdmissionListType   = "aweb.team-admission-list/1\n"
	teamAdmissionAnswerType = "aweb.team-admission-answer/1\n"

	teamAdmissionPath       = "/v1/teams/admission-requests"
	teamAdmissionHolderPath = teamAdmissionPath + "/holder"

	// keyHolderAsks is how often a holder asks for requests, and
	// keyHolderReads how long it goes on asking the service the team's
	// record named. One whose service or registry fails asks ever less often,
	// down to once in keyHolderRests.
	keyHolderAsks  = 3 * time.Second
	keyHolderReads = 5 * time.Minute
	keyHolderRests = time.Minute

	codeKeyHolderWaiting    = "key_holder_waiting"
	codeKeyHolderUnanswered = "key_holder_unanswered"
)

// signedAnswer is a holder's answer, as the service carries it.
type signedAnswer struct {
	Answer    string `json:"answer"`
	Signature string `json:"signature"`
}

// teamAdmissionAnswerText is what a holder signs.
type teamAdmissionAnswerText struct {
	TeamID        string                `json:"team_id"`
	ServiceURL    string                `json:"service_url"`
	RequestSHA256 string                `json:"request_sha256"`
	Certificate   string                `json:"certificate,omitempty"`
	Refused       *teamAdmissionRefused `json:"refused,omitempty"`
}

type teamAdmissionRefused struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// teamKeyHolder answers the requests for the teams whose keys this person's
// founder homes hold.
type teamKeyHolder struct {
	resolver awid.TXTResolver
	logf     func(string, ...any)
	services map[string]heldService
	said     map[string]string
	faults   map[string]holderPause
}

// holderPause is how long a holder leaves a team alone after its service or
// registry failed it, and until when.
type holderPause struct {
	length time.Duration
	until  time.Time
}

// heldService is the service a team's record named when it was read.
type heldService struct {
	base, origin string
	readAt       time.Time
}

func newTeamKeyHolder(resolver awid.TXTResolver, logf func(string, ...any)) *teamKeyHolder {
	return &teamKeyHolder{resolver: resolver, logf: logf, services: map[string]heldService{}, said: map[string]string{}, faults: map[string]holderPause{}}
}

// run answers requests until ctx ends. Between them it holds no lock and no
// key.
func (h *teamKeyHolder) run(ctx context.Context) {
	for {
		h.answerAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(keyHolderAsks):
		}
	}
}

func (h *teamKeyHolder) answerAll(ctx context.Context) {
	// The founding this person chose may be in a home of its own.
	chosen := ""
	if selected, err := personlocal.Selected(); err == nil && selected.Kind == "founder" {
		chosen = selected.Home
	}
	teams, err := orgcreate.HeldTeams(chosen)
	h.say("", err)
	for _, team := range teams {
		pause, paused := h.faults[team.TeamID]
		if paused && time.Now().Before(pause.until) {
			continue
		}
		undecided, err := h.answerTeam(ctx, team)
		h.say(team.TeamID, errors.Join(undecided, err))
		if err == nil {
			delete(h.faults, team.TeamID)
			continue
		}
		pause.length = min(max(2*pause.length, 2*keyHolderAsks), keyHolderRests)
		pause.until = time.Now().Add(pause.length)
		h.faults[team.TeamID] = pause
	}
}

// say logs err, once for as long as it lasts.
func (h *teamKeyHolder) say(team string, err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	if h.said[team] != text && text != "" {
		h.logf("key holder: %s %s", team, text)
	}
	h.said[team] = text
}

// answerTeam takes the requests that wait for team, and gives an answer to
// each it can decide; undecided is why it could not decide another.
func (h *teamKeyHolder) answerTeam(ctx context.Context, team orgcreate.HeldTeam) (undecided, err error) {
	domain, name, err := awid.ParseTeamID(team.TeamID)
	if err != nil {
		return nil, err
	}
	key, err := standinghome.LoadTeamKey(team.Home, domain, name)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	service, err := h.service(ctx, team, domain, name, key)
	var unserved *teamServerRecordMissing
	if errors.As(err, &unserved) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	waiting, err := h.hold(ctx, team, service, key)
	if err != nil {
		return nil, err
	}
	held := heldTeam{home: team.Home, id: team.TeamID, didKey: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), registryURL: team.Registry}
	for _, signed := range waiting {
		answer, err := h.answer(ctx, held, service, signed, key)
		if err != nil {
			undecided = err
			continue
		}
		if _, err := h.hold(ctx, team, service, key, answer); err != nil {
			return undecided, err
		}
	}
	return undecided, nil
}

// answer decides the request signed, and signs the answer.
func (h *teamKeyHolder) answer(ctx context.Context, held heldTeam, service heldService, signed string, key ed25519.PrivateKey) (signedAnswer, error) {
	answer, err := decide(ctx, held, []byte(signed), h.resolver)
	if err != nil {
		return signedAnswer{}, err
	}
	text, err := encodeHolderAnswer(held.id, service.origin, signed, answer)
	if err != nil {
		return signedAnswer{}, err
	}
	return signedAnswer{Answer: text, Signature: signaturewire.SignStd(key, []byte(teamAdmissionAnswerType+text))}, nil
}

func encodeHolderAnswer(team, origin, signed string, answer teamAdmissionAnswer) (string, error) {
	sum := sha256.Sum256([]byte(signed))
	text := teamAdmissionAnswerText{TeamID: team, ServiceURL: origin, RequestSHA256: hex.EncodeToString(sum[:])}
	var err error
	switch {
	case answer.refused != nil:
		text.Refused = &teamAdmissionRefused{Code: answer.refused.code, Message: answer.refused.message}
	case answer.certificate != nil:
		if text.Certificate, err = awid.EncodeTeamCertificateHeader(answer.certificate); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(text)
	return string(raw), err
}

// decide is held's home's answer to the request signed, of either kind.
func decide(ctx context.Context, held heldTeam, signed []byte, resolver awid.TXTResolver) (teamAdmissionAnswer, error) {
	if asksToLeave(signed) {
		request, err := readTeamLeaveRequest(signed)
		if err != nil {
			return teamAdmissionAnswer{}, err
		}
		return answerTeamLeave(ctx, held, request, resolver)
	}
	request, err := readTeamAdmissionRequest(signed)
	if err != nil {
		return teamAdmissionAnswer{}, err
	}
	return answerTeamAdmission(ctx, held, request, resolver)
}

// hold gives the service answers, and is the requests that wait for team.
func (h *teamKeyHolder) hold(ctx context.Context, team orgcreate.HeldTeam, service heldService, key ed25519.PrivateKey, answers ...signedAnswer) ([]string, error) {
	statement, err := awid.CanonicalJSONValue(map[string]any{
		"team_id": team.TeamID, "service_url": service.origin, "holder": team.MemberName, "made_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	return postHolderQueue(ctx, service, statement, signaturewire.SignStd(key, []byte(teamAdmissionListType+statement)), answers)
}

func postHolderQueue(ctx context.Context, service heldService, statement, signature string, answers []signedAnswer) ([]string, error) {
	body, err := json.Marshal(map[string]any{
		"statement": statement, "signature": signature, "answers": append([]signedAnswer{}, answers...),
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		Requests []string `json:"requests"`
	}
	err = postToService(ctx, "team admission requests", service.base, teamAdmissionHolderPath, body, &out)
	return out.Requests, err
}

// service is the one team's record names.
func (h *teamKeyHolder) service(ctx context.Context, team orgcreate.HeldTeam, domain, name string, key ed25519.PrivateKey) (heldService, error) {
	if known, ok := h.services[team.TeamID]; ok && time.Since(known.readAt) < keyHolderReads {
		return known, nil
	}
	delete(h.services, team.TeamID)
	if _, err := registrysel.CheckPin(ctx, h.resolver, domain, team.Registry); err != nil {
		return heldService{}, err
	}
	verified, err := readTeamServerWith(ctx, h.resolver, team.Registry, domain, name, team.TeamID,
		func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error) {
			return client.GetTeam(ctx, pin, domain, name, key)
		})
	if err != nil {
		return heldService{}, err
	}
	base, origin, err := awid.CanonicalTeamServerURL(verified.ServerURL)
	if err != nil {
		return heldService{}, err
	}
	known := heldService{base: base, origin: origin, readAt: time.Now()}
	h.services[team.TeamID] = known
	return known, nil
}

// askKeyHolder has the holder of the team's key admit effect's agent: the
// machine the agent runs on asks for it, at the team's service, and the same
// effect asks the same thing until the holder answers or the request ends.
// The agent's certificate answers it, whenever it was made.
func askKeyHolder(ctx context.Context, file string, effect seatBindingEffect, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	b := effect.binding
	if b.Team.Admission != "handoff" {
		return guardedAdmitOutput{}, seatBindingMismatch("--key-holder answers only a hand-off")
	}
	member, err := readMembershipBytes(effect.evidence.membership, "the handed-off membership artifact", effect.membership.SHA256, b)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	base, origin, err := awid.CanonicalTeamServerURL(b.Team.APIBase)
	if err != nil {
		return guardedAdmitOutput{}, seatBindingInputRefusal("input.binding.team.api_base: %v", err)
	}
	machine, err := readBoundMachine(b.Issuer, b.Person)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	// The signed request, once the service has it.
	kept := awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: filepath.Dir(file)}, Name: filepath.Base(file) + ".request"}
	signed, err := kept.ReadBounded(maxTeamAdmissionRequestBytes)
	asked := err == nil
	if errors.Is(err, fs.ErrNotExist) {
		if err := checkTeamWithoutPowers(ctx, resolver, b.Team); err != nil {
			var fault *holderFault
			if errors.As(err, &fault) {
				return guardedAdmitOutput{}, seatBindingUnavailable("%v", err)
			}
			return guardedAdmitOutput{}, err
		}
		signed, err = signTeamAdmissionRequest(effect, member.cert.TeamDIDKey, machine.self.key, seatEvidenceNow())
	}
	if err != nil {
		return guardedAdmitOutput{}, seatBindingUnavailable("the request in %s: %v", filepath.Dir(file), err)
	}
	request, err := readTeamAdmissionRequest(signed)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if request.effect.seat.DIDKey != effect.seat.DIDKey || request.effect.binding.Team.ID != b.Team.ID || request.effect.arguments["name"] != effect.arguments["name"] {
		return guardedAdmitOutput{}, seatBindingMismatch("the request in %s is not this one", filepath.Dir(file))
	}

	ended := !seatEvidenceNow().Before(request.ends)
	var out teamAdmissionAsked
	asking := askService(ctx, base, signed, &out)
	// The service keeps a request that has ended only for a while: what it
	// says of one it no longer has settles nothing.
	if asking != nil && !ended {
		return guardedAdmitOutput{}, asking
	}
	if !asked {
		if err := kept.Write(signed); err != nil {
			return guardedAdmitOutput{}, err
		}
	}
	if out.Answer != nil {
		cert, err := out.Answer.certificate(request, member.cert.TeamDIDKey, origin)
		var refused *refusal
		if errors.As(err, &refused) && refused.code == codeAgentAdmittedAlready {
			// By another computer with the same key, which answered second.
			found, registryErr := registeredOf(ctx, effect, resolver)
			if registryErr != nil {
				return guardedAdmitOutput{}, registryErr
			}
			if found != nil {
				cert, err = found, nil
			}
		}
		if err != nil {
			return guardedAdmitOutput{}, err
		}
		return admittedByHolder(ctx, effect, cert, resolver)
	}
	whose := holdersComputer(out.Holder, b.Team.Namespace)
	if !ended {
		return guardedAdmitOutput{}, &refusal{code: codeKeyHolderWaiting, exit: 1,
			message: fmt.Sprintf("Waiting for %s to let this agent into %s. If it is off, start the agent again when it is on.", whose, b.Team.Name)}
	}
	// The holder may have admitted the agent and not said so.
	cert, err := registeredOf(ctx, effect, resolver)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if cert != nil {
		return admittedByHolder(ctx, effect, cert, resolver)
	}
	var unavailable *refusal
	if errors.As(asking, &unavailable) && unavailable.code == codeSeatBindingUnavailable {
		return guardedAdmitOutput{}, asking
	}
	return guardedAdmitOutput{}, refuse(codeKeyHolderUnanswered, "No answer from %s. Start the agent again when it is on.", whose)
}

// teamAdmissionAsked is the service's answer to a request.
type teamAdmissionAsked struct {
	Answer *signedAnswer `json:"answer"`
	Holder string        `json:"holder"`
}

// askService posts the request signed to the service at base. Its refusal has
// its own code and words, and a failure that may pass is
// seat_binding_unavailable.
func askService(ctx context.Context, base string, signed []byte, out *teamAdmissionAsked) error {
	err := postToService(ctx, "team admission request", base, teamAdmissionPath, signed, out)
	if err == nil {
		return nil
	}
	code := awid.RefusalCode(err)
	if code == "" || serviceFault(err) {
		return seatBindingUnavailable("The team's service could not be reached; try again in a while: %v", err)
	}
	message := err.Error()
	if _, said, coded := awid.CodedRefusal(err); coded {
		message = said
	}
	return &refusal{code: code, message: message, exit: 2}
}

// holdersComputer says which computer holds the keys of domain's teams, whose
// holder calls itself name, if it ever asked.
func holdersComputer(name, domain string) string {
	if name == "" {
		return "the computer of whoever set up " + domain
	}
	return name + "'s computer"
}

// certificate is the one a answers request with, for the agent it names; a
// refusal is the error.
func (a signedAnswer) certificate(request *teamAdmissionRequest, teamDIDKey, origin string) (*awid.TeamCertificate, error) {
	text, err := a.read(request.effect.binding.Team.ID, teamDIDKey, origin, request.digest)
	if err != nil {
		return nil, err
	}
	cert, err := awid.DecodeTeamCertificateHeader(text.Certificate)
	if err != nil {
		return nil, seatBindingMismatch("the answer's certificate: %v", err)
	}
	if cert.TeamDIDKey != teamDIDKey {
		return nil, seatBindingMismatch("the answer's certificate is under another key than the team's")
	}
	return cert, nil
}

// read is what a says of the request whose digest is given, signed by the
// key of teamID for the service at origin; a refusal is the error.
func (a signedAnswer) read(teamID, teamDIDKey, origin, digest string) (teamAdmissionAnswerText, error) {
	var text teamAdmissionAnswerText
	team, err := awid.ExtractPublicKey(teamDIDKey)
	if err != nil {
		return text, err
	}
	signature, err := signaturewire.DecodeStdStrict(a.Signature)
	if err != nil || !ed25519.Verify(team, []byte(teamAdmissionAnswerType+a.Answer), signature) {
		return text, seatBindingMismatch("the answer to the request is not signed by the team's key")
	}
	if err := json.Unmarshal([]byte(a.Answer), &text); err != nil {
		return text, seatBindingMismatch("the answer to the request: %v", err)
	}
	if text.TeamID != teamID || text.ServiceURL != origin || text.RequestSHA256 != digest {
		return text, seatBindingMismatch("the answer is another request's")
	}
	if text.Refused != nil {
		return text, refuse(text.Refused.Code, "%s", text.Refused.Message)
	}
	return text, nil
}

// admittedByHolder is the admission cert is of effect's agent, which the
// team's registry must say is current.
func admittedByHolder(ctx context.Context, effect seatBindingEffect, cert *awid.TeamCertificate, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	encoded, err := awid.EncodeTeamCertificateFile(cert)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	sum := sha256.Sum256(encoded)
	b := effect.binding
	record := &admissionRecord{
		Version: admissionRecordVersion, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent,
		TeamID: b.Team.ID, RegistryURL: b.Team.RegistryURL, MemberDIDKey: effect.seat.DIDKey, Alias: effect.arguments["name"].(string),
		TeamDIDKey: cert.TeamDIDKey, CertificateID: cert.CertificateID,
		Certificate: base64.RawURLEncoding.EncodeToString(encoded), CertificateSHA256: hex.EncodeToString(sum[:]), State: admissionSigned,
	}
	if err := record.check(b.BindingID); err != nil {
		return guardedAdmitOutput{}, seatBindingMismatch("the certificate is not this agent's in %s: %v", b.Team.ID, err)
	}
	registry, err := currentCertificateRegistry(ctx, resolver, b.Team.Namespace, b.Team.RegistryURL)
	if err != nil {
		return guardedAdmitOutput{}, seatBindingUnavailable("%v", err)
	}
	switch registration := classifyRegistration(registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: b.Team.RegistryURL, Certificate: cert})); registration {
	case registrationCurrent:
		return admissionAnswer(effect, record, admissionStatusAdmitted, registrationCurrent), nil
	case registrationUnknown:
		return guardedAdmitOutput{}, seatBindingUnavailable("the registry has not confirmed this agent's certificate in %s", b.Team.ID)
	default:
		return guardedAdmitOutput{}, refuse(codeAdmissionNotCurrent, "this agent's certificate in %s is no longer current (%s); start a new agent", b.Team.ID, registration)
	}
}

// registeredOf is the current certificate the team's registry has of
// effect's agent, read with the agent's own key; nil when it has none.
func registeredOf(ctx context.Context, effect seatBindingEffect, resolver awid.TXTResolver) (*awid.TeamCertificate, error) {
	b := effect.binding
	key, err := awid.LoadSigningKey(filepath.Join(b.SeatHome, "signing.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, seatBindingUnavailable("read the agent's key: %v", err)
	}
	registry, err := currentCertificateRegistry(ctx, resolver, b.Team.Namespace, b.Team.RegistryURL)
	if err != nil {
		return nil, seatBindingUnavailable("%v", err)
	}
	listed, err := registry.ListCertificates(ctx, b.Team.RegistryURL, b.Team.Namespace, b.Team.Name, true, key)
	var refused *awid.RegistryError
	if errors.As(err, &refused) && refused.StatusCode == http.StatusForbidden {
		// A private team's, which shows it to its members alone.
		return nil, nil
	}
	if err != nil {
		return nil, seatBindingUnavailable("read the members of %s: %v", b.Team.ID, err)
	}
	for _, found := range listed {
		if found.MemberDIDKey == effect.seat.DIDKey && found.RevokedAt == "" {
			cert, err := registry.FetchTeamCertificate(ctx, b.Team.RegistryURL, b.Team.Namespace, b.Team.Name, found.CertificateID, key)
			if err != nil {
				return nil, seatBindingUnavailable("read this agent's certificate in %s: %v", b.Team.ID, err)
			}
			return cert, nil
		}
	}
	return nil, nil
}

// serviceFault is whether err is the service's own failure, which may pass,
// and no refusal.
func serviceFault(err error) bool {
	var answered *awid.APIError
	return !errors.As(err, &answered) || answered.StatusCode >= http.StatusInternalServerError || answered.StatusCode == http.StatusTooManyRequests
}

// startKeyHolder has this computer answer for the teams whose keys a founding
// left on it: the wake service does. The founding stands without it.
func startKeyHolder(ctx context.Context, service func() (wakeservice.Service, error), errOut io.Writer) {
	out, err := startWakeService(ctx, service)
	if err != nil {
		fmt.Fprintf(errOut, "Warning: %v. New agent starts in ordinary teams, including yours, wait for the holder on this computer.\n", err)
		fmt.Fprintln(errOut, "On the holder's computer, run `aweb wake service install` or rerun `aweb machine add`. Without a supported service manager, supervise `aweb wake run --framework-node <absolute-node-path>` with its standing wake store.")
		return
	}
	fmt.Fprintln(errOut, "While the wake service runs here, it admits agents that members start into ordinary teams, including yours.")
	for _, warning := range out.Warnings {
		fmt.Fprintf(errOut, "Warning: %s\n", warning)
	}
}
