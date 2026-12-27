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
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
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

	// keyHolderAsks is the least time between a holder's calls for one team,
	// each of which its service may hold open while no request waits, and
	// keyHolderReads how long it goes on asking the service the team's
	// record named. One whose service or registry fails asks ever less often,
	// down to once in keyHolderRests.
	keyHolderAsks = 3 * time.Second
	// keyHolderUnseen is how long after its request was made a machine waits
	// for a team no holder has ever asked for, so that one just started is
	// seen: a few of its rounds.
	keyHolderUnseen = 3 * keyHolderAsks
	keyHolderReads  = 5 * time.Minute
	keyHolderRests  = time.Minute

	teamServerSetNote = "team-server-set"

	codeKeyHolderWaiting = "key_holder_waiting"
	codeKeyHolderUnseen  = "key_holder_unseen"
	// codeKeyHolderUnsupported is a service with no admission-request routes:
	// one older than this client.
	codeKeyHolderUnsupported = "key_holder_unsupported"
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
	// report, when set, is given the holder's state each time it changes:
	// the wake service keeps it in its status file.
	report   func(wake.KeyHolderStatus)
	state    wake.KeyHolderStatus
	services map[string]heldService
	// began is when the last call for each team began, asking which of them
	// have no answer yet, and answers where those arrive. Only run's own
	// goroutine touches anything but answers.
	began   map[string]time.Time
	asking  map[string]bool
	answers chan holderCall
	said    map[string]string
	faults  map[string]holderPause
	// serverSet is when this computer last set a team's server, as it was at
	// the last round (noteTeamServerSet).
	serverSet time.Time
	// invited is when to read each waiting invitation again, by its ID, and
	// each issuer that did not answer, by its URL (carryOutInvitations).
	invited map[string]holderPause
}

// holderPause is how long a holder leaves a team alone after its service or
// registry failed it, and until when.
type holderPause struct {
	length time.Duration
	until  time.Time
}

// longer is the pause after p: its bound is twice as long, up to
// keyHolderRests, and it is drawn within that, as a machine's is
// (machineActRetryWait), so that holders whose calls a deploy dropped together
// do not come back together.
func (p holderPause) longer() holderPause {
	length := min(max(2*p.length, 2*keyHolderAsks), keyHolderRests)
	return holderPause{length: length, until: time.Now().Add(machineActRetryWait(length, rand.Float64()))}
}

// holderCall is what service answered a call for team: the requests that
// wait.
type holderCall struct {
	team    orgcreate.HeldTeam
	service heldService
	waiting []string
	err     error
}

// heldService is the service a team's record named when it was read.
type heldService struct {
	base, origin string
	readAt       time.Time
}

func newTeamKeyHolder(resolver awid.TXTResolver, logf func(string, ...any)) *teamKeyHolder {
	return &teamKeyHolder{resolver: resolver, logf: logf, services: map[string]heldService{}, began: map[string]time.Time{}, asking: map[string]bool{}, answers: make(chan holderCall), said: map[string]string{}, faults: map[string]holderPause{}, invited: map[string]holderPause{}}
}

// run answers requests until ctx ends. Between them it holds no lock and no
// key, and a call for one team keeps no other waiting.
func (h *teamKeyHolder) run(ctx context.Context) {
	h.announce()
	for {
		homes := h.ask(ctx)
		h.invitations(ctx, homes)
		select {
		case <-ctx.Done():
			return
		case answer := <-h.answers:
			h.settle(ctx, answer)
		case <-time.After(keyHolderAsks):
		}
	}
}

// chosenFounding is the founder home this person selected, which may be a
// home of its own outside the founder directory; "" for none.
func chosenFounding() string {
	if selected, err := personlocal.Selected(); err == nil && selected.Kind == "founder" {
		return selected.Home
	}
	return ""
}

// publish gives the holder's state to report, if any.
func (h *teamKeyHolder) publish() {
	if h.report != nil {
		h.report(h.state)
	}
}

// announce says once, as the holder starts, which teams' keys it holds and at
// which registry it reads each, or that it holds none and where it looked.
func (h *teamKeyHolder) announce() {
	teams, err := orgcreate.HeldTeams(chosenFounding())
	if len(teams) == 0 {
		root, rootErr := awconfig.PathInUserState("founder")
		if rootErr != nil {
			root = "the founder directory"
		}
		why := ""
		if err != nil {
			why = ": " + err.Error()
		}
		none := fmt.Sprintf("no completed founding under %s or in the selected founder home, so it answers no request%s", root, why)
		h.logf("key holder: holds no team's key: %s", none)
		h.state.Teams, h.state.None = nil, none
		h.publish()
		return
	}
	held := make([]string, 0, len(teams))
	h.state.Teams, h.state.None = nil, ""
	for _, team := range teams {
		held = append(held, team.TeamID+" at "+team.Registry)
		h.state.Teams = append(h.state.Teams, wake.KeyHolderTeam{TeamID: team.TeamID, Registry: team.Registry})
	}
	h.logf("key holder: holds %s", strings.Join(held, ", "))
	h.publish()
}

// ask begins a call for each team that has none open and whose last began long
// enough ago, and gives the founder homes of all.
func (h *teamKeyHolder) ask(ctx context.Context) (homes []string) {
	teams, err := orgcreate.HeldTeams(chosenFounding())
	h.say("", err)
	if set := teamServerSetAt(); !set.Equal(h.serverSet) {
		h.serverSet = set
		clear(h.faults)
	}
	for _, team := range teams {
		if !slices.Contains(homes, team.Home) {
			homes = append(homes, team.Home)
		}
		now := time.Now()
		if h.asking[team.TeamID] || now.Before(h.faults[team.TeamID].until) || now.Before(h.began[team.TeamID].Add(keyHolderAsks)) {
			continue
		}
		h.began[team.TeamID] = now
		service, body, err := h.call(ctx, team)
		if err != nil {
			h.over(team, nil, err)
			continue
		}
		h.asking[team.TeamID] = true
		go func() {
			answer := holderCall{team: team, service: service}
			answer.waiting, answer.err = postHolderQueue(ctx, service, body)
			select {
			case h.answers <- answer:
			case <-ctx.Done():
			}
		}()
	}
	return homes
}

// settle answers the requests that a call for a team gave.
func (h *teamKeyHolder) settle(ctx context.Context, answer holderCall) {
	delete(h.asking, answer.team.TeamID)
	undecided, err := h.answerTeam(ctx, answer)
	h.over(answer.team, undecided, err)
}

// over ends a call for team, which failed when err is set; undecided is why a
// request it gave could not be decided.
func (h *teamKeyHolder) over(team orgcreate.HeldTeam, undecided, err error) {
	pause := h.faults[team.TeamID]
	var unserved *teamServerRecordMissing
	if errors.As(err, &unserved) {
		// Nobody can ask for this team yet. Its server is set where its key
		// is, which the note tells; else it is found within keyHolderRests.
		h.say(team.TeamID, nil)
		h.faults[team.TeamID] = pause.longer()
		return
	}
	h.say(team.TeamID, errors.Join(undecided, err))
	if err == nil {
		delete(h.faults, team.TeamID)
		return
	}
	h.faults[team.TeamID] = pause.longer()
}

func (h *teamKeyHolder) invitations(ctx context.Context, homes []string) {
	for _, home := range homes {
		h.say(home, h.carryOutInvitations(ctx, home))
	}
}

// noteTeamServerSet notes on this computer that a team's server was set here,
// so that a holder which left the team alone asks for it at once. Without the
// note it finds the server a little later.
func noteTeamServerSet() {
	path, err := awconfig.PathInUserState(teamServerSetNote)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
}

// teamServerSetAt is when noteTeamServerSet last ran, zero for never.
func teamServerSetAt() time.Time {
	path, err := awconfig.PathInUserState(teamServerSetNote)
	if err != nil {
		return time.Time{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// say logs err, once for as long as it lasts.
func (h *teamKeyHolder) say(team string, err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	if h.said[team] != text && text != "" {
		h.logf("key holder: %s %s", team, text)
		h.state.LastError, h.state.LastErrorAt = strings.TrimSpace(team+" "+text), time.Now().UTC()
		h.publish()
	}
	h.said[team] = text
}

// call is the call that asks for the requests that wait for team, signed, and
// the service to make it at.
func (h *teamKeyHolder) call(ctx context.Context, team orgcreate.HeldTeam) (heldService, []byte, error) {
	key, domain, name, err := heldTeamKey(team)
	if err != nil {
		return heldService{}, nil, err
	}
	defer clear(key)
	service, err := h.service(ctx, team, domain, name, key)
	if err != nil {
		return heldService{}, nil, err
	}
	body, err := holderQueueBody(team, service, key)
	return service, body, err
}

func heldTeamKey(team orgcreate.HeldTeam) (key ed25519.PrivateKey, domain, name string, err error) {
	if domain, name, err = awid.ParseTeamID(team.TeamID); err != nil {
		return nil, "", "", err
	}
	key, err = standinghome.LoadTeamKey(team.Home, domain, name)
	return key, domain, name, err
}

// answerTeam gives an answer to each request of asked that it can decide;
// undecided is why it could not decide another.
func (h *teamKeyHolder) answerTeam(ctx context.Context, asked holderCall) (undecided, err error) {
	team, service := asked.team, asked.service
	if routeMissing(asked.err) {
		return nil, fmt.Errorf("the team's service at %s does not support key-holder admission: it is older than this client, so no request reaches this holder (%w)", service.base, asked.err)
	}
	if asked.err != nil || len(asked.waiting) == 0 {
		return nil, asked.err
	}
	key, _, _, err := heldTeamKey(team)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	held := heldTeam{home: team.Home, id: team.TeamID, didKey: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), registryURL: team.Registry}
	for _, signed := range asked.waiting {
		answer, err := h.answer(ctx, held, service, signed, key)
		if err != nil {
			undecided = err
			continue
		}
		body, err := holderQueueBody(team, service, key, answer)
		if err != nil {
			return undecided, err
		}
		if err := postHolderAnswer(ctx, service, body); err != nil {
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

// holderQueueBody is a call that gives the service answers and asks for the
// requests that wait for team.
func holderQueueBody(team orgcreate.HeldTeam, service heldService, key ed25519.PrivateKey, answers ...signedAnswer) ([]byte, error) {
	statement, err := awid.CanonicalJSONValue(map[string]any{
		"team_id": team.TeamID, "service_url": service.origin, "holder": team.MemberName, "made_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	return signedHolderQueue(statement, signaturewire.SignStd(key, []byte(teamAdmissionListType+statement)), answers)
}

func signedHolderQueue(statement, signature string, answers []signedAnswer) ([]byte, error) {
	return json.Marshal(map[string]any{
		"statement": statement, "signature": signature, "answers": append([]signedAnswer{}, answers...),
	})
}

// holderQueue is what the service answers to a holder's call.
type holderQueue struct {
	Requests []string `json:"requests"`
}

func postHolderQueue(ctx context.Context, service heldService, body []byte) ([]string, error) {
	var out holderQueue
	err := postToServiceHeld(ctx, "team admission requests", service.base, teamAdmissionHolderPath, body, &out)
	return out.Requests, err
}

// postHolderAnswer gives the service an answer. Nothing is waited for in it, so
// it has the bound of an ordinary call: the holder's other teams wait for it.
func postHolderAnswer(ctx context.Context, service heldService, body []byte) error {
	return postToService(ctx, "team admission answer", service.base, teamAdmissionHolderPath, body, &holderQueue{})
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
// Only the holder's signed answer to that request can settle the admission.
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
	// Keep the original bytes before the first POST, which can be accepted
	// even when the client never receives a response.
	kept := awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: filepath.Dir(file)}, Name: filepath.Base(file) + ".request"}
	signed, err := kept.ReadBounded(maxTeamAdmissionRequestBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if err := checkTeamWithoutPowers(ctx, resolver, b.Team); err != nil {
			var fault *holderFault
			if errors.As(err, &fault) {
				return guardedAdmitOutput{}, seatBindingUnavailable("%v", err)
			}
			return guardedAdmitOutput{}, err
		}
		signed, err = signTeamAdmissionRequest(effect, member.cert.TeamDIDKey, machine.self.key, seatEvidenceNow())
		if err == nil {
			path, pathErr := kept.Path()
			if pathErr != nil {
				return guardedAdmitOutput{}, pathErr
			}
			err = atomicfile.WriteExclusive(path, signed, 0o600)
			if errors.Is(err, fs.ErrExist) {
				signed, err = kept.ReadBounded(maxTeamAdmissionRequestBytes)
			}
		}
	}
	if err != nil {
		return guardedAdmitOutput{}, seatBindingUnavailable("the request in %s: %v", filepath.Dir(file), err)
	}
	request, err := readTeamAdmissionRequest(signed)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	expected, err := teamAdmissionRequestText(effect, member.cert.TeamDIDKey, request.madeAt, request.endsAt)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if request.text != expected {
		return guardedAdmitOutput{}, seatBindingMismatch("the retained request does not match the admission intent at %s", file)
	}

	var out teamAdmissionAsked
	asking := askService(ctx, base, signed, &out)
	ended := !seatEvidenceNow().Before(request.ends)
	// A service without the routes says so whenever it is asked.
	if unsupported := (*refusal)(nil); errors.As(asking, &unsupported) && unsupported.code == codeKeyHolderUnsupported {
		return guardedAdmitOutput{}, asking
	}
	// The service keeps a request that has ended only for a while: what it
	// says of one it no longer has settles nothing.
	if asking != nil && !ended {
		return guardedAdmitOutput{}, asking
	}
	if out.Answer != nil {
		cert, err := out.Answer.certificate(request, member.cert.TeamDIDKey, origin)
		if err != nil {
			return guardedAdmitOutput{}, err
		}
		return admittedByHolder(ctx, effect, cert, resolver)
	}
	whose := holdersComputer(out.Holder, b.Team.Namespace)
	// The service answered that no holder has ever asked for this team: once a
	// holder just started would have asked, say what to start rather than wait
	// the request out. A service that did not answer says nothing of holders.
	if made, err := time.Parse(time.RFC3339, request.madeAt); asking == nil && out.Holder == "" && err == nil && !seatEvidenceNow().Before(made.Add(keyHolderUnseen)) {
		return guardedAdmitOutput{}, refuse(codeKeyHolderUnseen, "No key holder has ever asked for the requests of %s, so nothing will answer this admission. On %s, `aweb wake service status` says whether the holder runs, and `aweb wake service install` starts it; a holder logs as it starts which teams it holds. Then start the agent again.", b.Team.ID, whose)
	}
	if !ended {
		return guardedAdmitOutput{}, &refusal{code: codeKeyHolderWaiting, exit: 1,
			message: fmt.Sprintf("Waiting for %s to let this agent into %s. If it is off, start the agent again when it is on.", whose, b.Team.Name)}
	}
	return guardedAdmitOutput{}, seatBindingUnavailable("No signed answer for this admission: %s did not answer within %.0fs. Its key holder is off, or cannot reach the team's service. On that computer, `aweb wake service status` says whether the holder runs, and `aweb wake service install` starts it. Retry the same admission with --expected-binding-file %q once it runs. If the answer stays unavailable, ask the team's key holder to reconcile the retained request.", whose, teamAdmissionRequestLife.Seconds(), file)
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
	if routeMissing(err) {
		return refuse(codeKeyHolderUnsupported, "The team's service at %s does not support key-holder admission: it is older than this client, so no key holder can be asked. Admit this agent where the team's key is, or wait until that service is updated.", base)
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
	if err != nil || !signaturewire.Verify(signaturewire.Proof{
		PublicKey: team,
		Payload:   []byte(teamAdmissionAnswerType + a.Answer),
		Signature: signature,
	}) {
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

// routeMissing is whether err is a service's 404 with no refusal code: the
// answer for a path it does not serve, where the admission-request routes'
// own 404s are coded (team_not_found).
func routeMissing(err error) bool {
	var answered *awid.APIError
	return errors.As(err, &answered) && answered.StatusCode == http.StatusNotFound && awid.RefusalCode(err) == ""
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
		// Where nothing can keep a service, the warning's own command is the
		// one that works.
		var not *refusal
		if !errors.As(err, &not) || not.code != wakeservice.CodeUnsupported {
			fmt.Fprintln(errOut, "On the holder's computer, run `aweb wake service install` or rerun `aweb machine add`.")
		}
		return
	}
	fmt.Fprintln(errOut, "While the wake service runs here, it admits agents that members start into ordinary teams, including yours.")
	for _, warning := range out.Warnings {
		fmt.Fprintf(errOut, "Warning: %s\n", warning)
	}
}
