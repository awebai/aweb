package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// A machine's owner starts and stops an agent on it with a signed act, which
// the machine checks, runs once and answers with its own signature
// (docs/machine-act.md). The service that carries an act holds
// no key: it can drop or delay one, and can neither make nor change one.

const (
	// machineActOwnerKeyKept is how long the owner's key, read at the
	// registry, is used again: the bound a chain's status is kept for.
	machineActOwnerKeyKept = 60 * time.Second
	// machineActAnswerKept is how long after an act has ended the service
	// may still be given its answer.
	machineActAnswerKept = 60 * time.Second
	// machineActRunLimit bounds one framework command an act runs.
	machineActRunLimit = 5 * time.Minute

	// The codes of a failure that are the machine's own, where the framework
	// gave none.
	machineActInterrupted = "interrupted"
	machineActNotLaunched = "not_launched"
	machineActUnanswered  = "framework_unanswered"
	// The start failed and what it left to say why is not a code the
	// machine passes on.
	machineActStartUnexplained = "start_unexplained"
	// The start failed with its seat's request at the team's service and no
	// final answer to it: the seat's home is kept, and holds its name.
	machineActSeatUnsettled = "seat_admission_unsettled"
	// The start failed and nothing of it is left: starting again can work.
	machineActStartLeftNothing = "start_left_nothing"
	// The start failed, its seat is a member of the team, and the seat's
	// leave has not completed: its home is kept, and holds its name.
	machineActSeatNotReleased = "seat_not_released"
	// The start failed and the framework kept its home, which holds its
	// name, for a reason that is neither of those.
	machineActStartHomeKept = "start_home_kept"
)

// machineActSeatRefusal reports whether code is one a start's answer
// carries as the refusal of its seat (docs/machine-act.md, "Why a seat was
// not admitted"): a code the team's service refuses an admission with, or
// the client's own for an admission the service named and refused, whose
// reason is not passed on. The seat's accept leaves one beside the act the
// machine handed it.
func machineActSeatRefusal(code string) bool {
	return code == seatAdmissionRefused || awid.AgentAdmissionCodeRefuses(code)
}

// signedMachineAct is an act as the service carries it: the canonical JSON
// its owner signed, and the signature.
// Beside an agent.start the service gives what the start needs and the
// owner did not sign: Membership, the owner's certificate in the act's team
// as that team's registry serves it, and Invitation, the seat's invitation
// to a team whose key the service holds. Neither is believed: the machine
// proves the first at the registries, and the second is worth nothing
// without the machine's key.
// It is also the file the machine hands a start (machine_act_handed.go).
// The act and the certificate are signed and public to the team; the
// invitation is the one secret: it admits a seat, though only one this
// machine states, with its key, that it made on this act.
type signedMachineAct struct {
	Act        string `json:"act"`
	Signature  string `json:"signature"`
	Membership string `json:"membership,omitempty"`
	Invitation string `json:"invitation,omitempty"`
}

// machineActs answers the acts of the owner of the machine in home, running
// them in the organisation's directory.
type machineActs struct {
	home      standinghome.Home
	directory string
	// seen is the directory of the acts this machine has seen, one file
	// each, kept until the act has ended.
	seen      string
	resolver  awid.TXTResolver
	framework frameworkbundle.Framework
	now       func() time.Time
	logf      func(string, ...any)
	keys      map[string]machineActOwnerKey
	// record writes the directory the machine made for its owner's agents
	// into its act service record.
	record func(directory string) error
	// described is what the framework last said the machine runs and
	// offers, by owner.
	described map[string]machineDescribed
	// permanents is what the registry last said of whose the permanent
	// agents here are, for a describe alone: a start and a stop ask anew.
	permanents map[permanentAsked]permanentSaid
	// logins is the sign-ins of harnesses this machine runs for its owner.
	logins *harnessLogins
}

type machineActOwnerKey struct {
	didKey string
	readAt time.Time
}

// seenMachineAct is the machine's record of one act: its bytes' digest, when
// it ends, and the answer once there is one. A record with no answer is an
// act whose run was interrupted.
type seenMachineAct struct {
	Version   int           `json:"version"`
	ActSHA256 string        `json:"act_sha256"`
	ExpiresAt time.Time     `json:"expires_at"`
	Answer    *signedAnswer `json:"answer,omitempty"`
	Confirmed bool          `json:"confirmed,omitempty"`
}

// machineActRuns is what each act of the closed list runs, once every check
// has passed. It is given the act as the service carried it, and returns the
// answer's outcome and what goes with it; the machine fills in which act it
// answers, and signs.
var machineActRuns = map[string]func(*machineActs, context.Context, *awid.MachineAct, signedMachineAct) awid.MachineActAnswer{
	"agent.start": (*machineActs).startAgent,
	"agent.stop": func(m *machineActs, ctx context.Context, act *awid.MachineAct, _ signedMachineAct) awid.MachineActAnswer {
		return ran(m.stopAgent(ctx, act))
	},
	"machine.describe": func(m *machineActs, ctx context.Context, act *awid.MachineAct, _ signedMachineAct) awid.MachineActAnswer {
		return m.describe(ctx, act)
	},
	// Signing a harness in and out, with the harness's own command.
	"harness.login.start":  harnessAct((*machineActs).harnessLoginStart),
	"harness.login.input":  harnessAct((*machineActs).harnessLoginInput),
	"harness.login.status": harnessAct((*machineActs).harnessLoginStatus),
	"harness.login.cancel": harnessAct((*machineActs).harnessLoginCancel),
	"harness.logout":       harnessAct((*machineActs).harnessLogout),
}

// ran is the answer of an act with an outcome and, for a refusal or a
// failure, its code.
func ran(outcome, code string) awid.MachineActAnswer {
	return awid.MachineActAnswer{Outcome: outcome, Code: code}
}

// answer checks signed, runs it when every check passes and it was not seen
// before, and returns the machine's signed answer; before is true for the
// answer it kept when it first saw these bytes. The error is only for a
// machine that cannot answer at all: its own identity or its disk failed.
func (m *machineActs) answer(ctx context.Context, signed signedMachineAct) (_ signedAnswer, before bool, _ error) {
	self, err := loadStandingIdentity(m.home, m.resolver)
	if err != nil {
		return signedAnswer{}, false, err
	}
	signing := []byte(awid.MachineActPrefix + signed.Act)
	requestID, digest := "", awid.MachineActSHA256(signing)
	sign := func(answer awid.MachineActAnswer) (signedAnswer, error) {
		answer.RequestID, answer.ActSHA256, answer.Machine = requestID, digest, self.id
		answer.AnsweredAt = awid.OwnerActTime(m.now())
		text, signature, err := awid.SignMachineActAnswer(self.key, answer)
		return signedAnswer{Answer: text, Signature: signature}, err
	}
	refuse := func(code string) (signedAnswer, bool, error) {
		refused, err := sign(ran(awid.MachineActRefused, code))
		return refused, false, err
	}
	// The act's own shape, before anything else is read.
	act, err := awid.ReadMachineAct(signing)
	if err != nil {
		return refuse(strictjson.Code(err))
	}
	requestID = act.RequestID
	if code, err := m.proved(ctx, self, act, signed.Signature); err != nil {
		return signedAnswer{}, false, err
	} else if code != "" {
		return refuse(code)
	}

	// The act is its owner's. From here it is run at most once.
	record, fresh, err := m.see(act)
	if err != nil {
		return signedAnswer{}, false, err
	}
	if !fresh {
		switch {
		case record.ActSHA256 != act.SHA256:
			return refuse(awid.MachineActReplayed)
		case record.Answer != nil:
			return *record.Answer, true, nil
		}
		// Seen, and never answered: its run was interrupted.
		kept, err := m.keep(act, record, sign, ran(awid.MachineActFailed, machineActInterrupted))
		return kept, false, err
	}
	result := machineActRuns[act.Act](m, ctx, act, signed)
	m.logf("machine act %s: %s %s %s %s", act.RequestID, act.Act, result.Outcome, result.Code, result.Check)
	kept, err := m.keep(act, record, sign, result)
	return kept, false, err
}

// proved makes the checks that prove act its owner's instruction to this
// machine, now, and returns the code of the first that fails: it names this
// machine; its owner is the parent in the machine's own installed
// certificate; the time is within its window; and its signature verifies
// under the owner's current key, of an owner and a machine still valid.
func (m *machineActs) proved(ctx context.Context, self *standingIdentity, act *awid.MachineAct, signature string) (string, error) {
	if act.Machine != self.id {
		return awid.MachineActNotThisMachine, nil
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return "", err
	}
	// The person in the machine's own installed certificate: its parent.
	if parent := chain.Leaf().Parent(); chain.Leaf().ID() != self.id || parent.Kind() != awid.IDParentKindIdentity || parent.ID() != act.Owner {
		return awid.MachineActNotTheOwner, nil
	}
	if err := act.CheckWindow(m.now()); err != nil {
		return strictjson.Code(err), nil
	}
	ownerKey, err := m.ownerKey(ctx, self, chain.Leaf().Domain(), act.Owner)
	if err != nil {
		m.logf("machine act %s: its owner has no key this machine can hold them to: %v", act.RequestID, err)
		return awid.MachineActOwnerKeyUnavailable, nil
	}
	if err := act.VerifySignature(ownerKey, signature); err != nil {
		return strictjson.Code(err), nil
	}
	return "", nil
}

// keep signs the answer to act and keeps it in the act's record.
func (m *machineActs) keep(act *awid.MachineAct, record seenMachineAct, sign func(awid.MachineActAnswer) (signedAnswer, error), result awid.MachineActAnswer) (signedAnswer, error) {
	answer, err := sign(result)
	if err != nil {
		return signedAnswer{}, err
	}
	record.Answer = &answer
	return answer, m.write(act.RequestID, record)
}

// ownerKey is the current key of the machine's owner, id, read at the
// machine's registry and kept for machineActOwnerKeyKept. It is a key only
// of an owner who is still valid, over a machine that still is: the status
// of the machine's own chain, read with it, must hold the owner a current
// person at that key and the machine a valid agent under them. A revoked
// owner, or a revoked machine, has no key here.
func (m *machineActs) ownerKey(ctx context.Context, self *standingIdentity, domain, id string) (string, error) {
	if kept, ok := m.keys[id]; ok && m.now().Sub(kept.readAt) < machineActOwnerKeyKept {
		return kept.didKey, nil
	}
	client, err := registrysel.Client(m.resolver, self.record.RegistryURL)
	if err != nil {
		return "", err
	}
	resolution, err := client.ResolveKeyAt(ctx, self.record.RegistryURL, id)
	if err != nil {
		return "", err
	}
	if resolution.CurrentDIDKey == "" {
		return "", fmt.Errorf("the registry names no current key for %s", id)
	}
	issuer := seatBindingIssuer{IdentityHome: m.home.Root, ID: self.id, Domain: domain, RegistryURL: self.record.RegistryURL, DIDKey: self.record.DID}
	machine, err := readBoundMachine(issuer, id)
	if err != nil {
		return "", err
	}
	status, err := readSeatStatus(ctx, issuer, machine.self.chain, machine.subject(), m.resolver)
	if err != nil {
		return "", err
	}
	if _, err := checkSeatBindingPerson(domain, id, resolution.CurrentDIDKey, status); err != nil {
		return "", err
	}
	if _, err := machine.check(issuer, id, status); err != nil {
		return "", err
	}
	if m.keys == nil {
		m.keys = map[string]machineActOwnerKey{}
	}
	m.keys[id] = machineActOwnerKey{didKey: resolution.CurrentDIDKey, readAt: m.now()}
	return resolution.CurrentDIDKey, nil
}

var machineActRecordName = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$`)

func (m *machineActs) recordPath(requestID string) string {
	return filepath.Join(m.seen, requestID+".json")
}

// see records act as seen, before it runs. It returns the record, and
// whether this is the first time: a record already there is returned as it
// is, and nothing is written.
func (m *machineActs) see(act *awid.MachineAct) (seenMachineAct, bool, error) {
	if err := os.MkdirAll(m.seen, 0o700); err != nil {
		return seenMachineAct{}, false, err
	}
	record := seenMachineAct{Version: 1, ActSHA256: act.SHA256, ExpiresAt: act.ExpiresAt()}
	data, err := json.Marshal(record)
	if err != nil {
		return seenMachineAct{}, false, err
	}
	err = atomicfile.WriteExclusive(m.recordPath(act.RequestID), data, 0o600)
	if err == nil {
		return record, true, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return seenMachineAct{}, false, err
	}
	record, err = m.read(act.RequestID + ".json")
	return record, false, err
}

func (m *machineActs) read(name string) (seenMachineAct, error) {
	var record seenMachineAct
	data, err := os.ReadFile(filepath.Join(m.seen, name))
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil || record.Version != 1 {
		return record, fmt.Errorf("the record of a seen act %s is not readable", name)
	}
	return record, nil
}

func (m *machineActs) write(requestID string, record seenMachineAct) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return atomicfile.Write(m.recordPath(requestID), data, 0o600)
}

// records is the names of the records of the acts this machine has seen.
func (m *machineActs) records() ([]string, error) {
	entries, err := os.ReadDir(m.seen)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if machineActRecordName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}

// unconfirmed is the answers the service has not said it holds.
func (m *machineActs) unconfirmed() ([]signedAnswer, error) {
	names, err := m.records()
	if err != nil {
		return nil, err
	}
	answers := []signedAnswer{}
	for _, name := range names {
		record, err := m.read(name)
		if err != nil {
			return nil, err
		}
		if record.Answer != nil && !record.Confirmed {
			answers = append(answers, *record.Answer)
		}
	}
	return answers, nil
}

// confirm notes that the service holds the answers to requestIDs, so they
// are given no more. A request_id the machine has not seen is passed over.
func (m *machineActs) confirm(requestIDs []string) error {
	for _, id := range requestIDs {
		if !machineActRecordName.MatchString(id + ".json") {
			continue
		}
		record, err := m.read(id + ".json")
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if record.Answer == nil || record.Confirmed {
			continue
		}
		record.Confirmed = true
		if err := m.write(id, record); err != nil {
			return err
		}
	}
	return nil
}

// forget removes the record of each act that has ended, with its skew, and
// whose answer the service may no longer ask for.
func (m *machineActs) forget() error {
	names, err := m.records()
	if err != nil {
		return err
	}
	for _, name := range names {
		record, err := m.read(name)
		if err != nil {
			return err
		}
		if m.now().Before(record.ExpiresAt.Add(awid.MachineActClockSkew + machineActAnswerKept)) {
			continue
		}
		if err := os.Remove(filepath.Join(m.seen, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// frameworkAnswer is the framework's answer to a command given --json.
type frameworkAnswer struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// runFramework runs the framework's verb in the organisation's directory and
// reads its JSON answer. A framework that could not run, or said nothing
// readable, is an answer with neither a result nor an error.
func (m *machineActs) runFramework(ctx context.Context, args ...string) frameworkAnswer {
	ctx, cancel := context.WithTimeout(ctx, machineActRunLimit)
	defer cancel()
	var answer frameworkAnswer
	stdout, stderr, exit, err := captureFramework(ctx, m.framework, m.directory, nil, args...)
	if err != nil || json.Unmarshal(stdout, &answer) != nil {
		m.logf("machine act: the framework's %s gave no answer (exit %d): %v %s", args[0], exit, err, strings.TrimSpace(string(stderr)))
		return frameworkAnswer{}
	}
	if answer.Error != nil {
		m.logf("machine act: the framework's %s refused %s: %s", args[0], answer.Error.Code, answer.Error.Message)
	}
	return answer
}

// seatHere is what the framework records of an agent's seat, or of a
// permanent agent's run.
type seatHere struct {
	Messaging struct {
		Kind    string `json:"kind"`
		Binding struct {
			// A permanent agent's: its address, ID and team.
			Address string `json:"address"`
			DIDAW   string `json:"did_aw"`
			TeamID  string `json:"team_id"`
			// An ordinary agent's.
			ID     string `json:"binding_id"`
			Issuer struct {
				ID string `json:"id"`
			} `json:"issuer"`
			Team struct {
				ID string `json:"id"`
			} `json:"team"`
		} `json:"binding"`
	} `json:"aweb.messaging"`
}

// agentHere is what the framework's status says of one agent. Kept is set
// for a home the framework kept when a start or a retire of it did not
// complete: what the seat's retire said, whether the home ever ran, and the
// seat it was made with.
type agentHere struct {
	Instance       string    `json:"instance"`
	Soul           string    `json:"agent"`
	Harness        string    `json:"harness"`
	Running        *bool     `json:"running"`
	CapabilityMeta seatHere  `json:"capabilityMeta"`
	Kept           *keptHome `json:"rollbackIncomplete"`
}

// keptHome is the framework's marker of a home it kept: the name, what the
// seat's retire said, whether the home ever ran, and the seat it was made
// with.
type keptHome struct {
	Instance string `json:"instance"`
	Said     map[string]struct {
		Reason string `json:"reason"`
	} `json:"compensationReported"`
	// Spawn is the framework's word of the start whose rollback kept the
	// home: the idempotency key the start was given, and whether it had
	// sent a launch. A home kept otherwise has none.
	Spawn *struct {
		IdempotencyKey   *string `json:"idempotencyKey"`
		LaunchDispatched *bool   `json:"launchDispatched"`
	} `json:"spawn"`
	Cleanup struct {
		CapabilityMeta seatHere `json:"capabilityMeta"`
	} `json:"cleanup"`
}

// leftBy reports whether the framework kept the home as the rollback of the
// start it was given key for.
func (h *keptHome) leftBy(key string) bool {
	return key != "" && h.Spawn != nil && h.Spawn.IdempotencyKey != nil && *h.Spawn.IdempotencyKey == key
}

// agents is every agent the framework's status lists in the organisation's
// directory; ok is false when the status could not be read.
func (m *machineActs) agents(ctx context.Context) (found []agentHere, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, machineActRunLimit)
	defer cancel()
	stdout, _, _, err := captureFramework(ctx, m.framework, m.directory, nil, "status", "--json")
	var status struct {
		Agents []struct {
			Instances []agentHere `json:"instances"`
		} `json:"agents"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err != nil || json.Unmarshal(stdout, &status) != nil {
		return nil, false
	}
	if status.Error != nil {
		// A directory where no agent was ever started has none.
		return nil, status.Error.Code == "E_NO_DEPLOYMENT"
	}
	for _, agent := range status.Agents {
		found = append(found, agent.Instances...)
	}
	return found, true
}

// agent is the agent called name there, if the status lists one.
func (m *machineActs) agent(ctx context.Context, name string) (found *agentHere, ok bool) {
	agents, ok := m.agents(ctx)
	for _, agent := range agents {
		if agent.Instance == name {
			return &agent, ok
		}
	}
	return nil, ok
}

// permanent reports whether the home is a permanent agent's: the agent's ID
// is its person's to give, and not this machine's.
func (a agentHere) permanent() bool { return a.CapabilityMeta.Messaging.Kind == "permanent-run" }

type permanentAsked struct{ owner, team, name, id string }

type permanentSaid struct {
	theirs bool
	at     time.Time
}

// theirs reports whether agent is one that act's owner starts and stops here
// in the team teamID: one this machine made, or a permanent agent with its
// home here that answers directly to that person. known is false when the
// registry did not say.
func (m *machineActs) theirs(ctx context.Context, agent *agentHere, act *awid.MachineAct, teamID string) (theirs, known bool) {
	binding := agent.CapabilityMeta.Messaging.Binding
	if !agent.permanent() {
		return binding.Issuer.ID == act.Machine && binding.Team.ID == teamID, true
	}
	domain, _, err := awid.ParseTeamID(teamID)
	if err != nil || binding.TeamID != teamID || binding.Address != domain+"/"+agent.Instance {
		return false, true
	}
	theirs, err = m.answersTo(ctx, domain, teamID, agent.Instance, binding.DIDAW, act.Owner)
	if err != nil {
		m.logf("machine act %s: whose %s is could not be read: %v", act.RequestID, binding.Address, err)
	}
	return theirs, err == nil
}

// lately is theirs, for a describe: what the registry said of a permanent
// agent is used again for as long as the owner's key is.
func (m *machineActs) lately(ctx context.Context, agent *agentHere, act *awid.MachineAct, teamID string) (theirs, known bool) {
	if !agent.permanent() {
		return m.theirs(ctx, agent, act, teamID)
	}
	asked := permanentAsked{act.Owner, teamID, agent.Instance, agent.CapabilityMeta.Messaging.Binding.DIDAW}
	if said, ok := m.permanents[asked]; ok && m.now().Sub(said.at) < machineActOwnerKeyKept {
		return said.theirs, true
	}
	theirs, known = m.theirs(ctx, agent, act, teamID)
	if known {
		if m.permanents == nil {
			m.permanents = map[permanentAsked]permanentSaid{}
		}
		m.permanents[asked] = permanentSaid{theirs, m.now()}
	}
	return theirs, known
}

// answersTo reports whether the permanent agent id has the address
// domain/name and answers directly to owner, by its address and its ID's
// chain as the registry gives them now. Nothing the agent's home says of its
// owner is read: the agent can write there.
func (m *machineActs) answersTo(ctx context.Context, domain, teamID, name, id, owner string) (bool, error) {
	self, err := loadStandingIdentity(m.home, m.resolver)
	if err != nil {
		return false, err
	}
	pin, err := registrysel.DomainRegistry(ctx, m.resolver, domain, self.record.RegistryURL)
	if err != nil {
		return false, err
	}
	client, err := registrysel.Client(m.resolver, pin)
	if err != nil {
		return false, err
	}
	// hosted: an address that is not there is said without looking on this
	// computer for the keys that would make it.
	registry := &orgPlan{registryURL: pin, client: client, hosted: true}
	resolved, err := registry.resolvePermanentAgent(ctx, m.resolver, domain, teamID, orgPermanentAgent{Name: name, Address: domain + "/" + name, Owner: &owner})
	if errors.As(err, new(unsignedAgent)) || slices.Contains([]string{"owner_conflict", "agent_identity_ineligible", "agent_unresolved"}, refusalCode(err)) {
		return false, nil
	}
	return err == nil && resolved.agent.ID == id, err
}

// team is the team teamID as the aweb-org.yaml of the organisation's
// directory declares it. What the owner's standing allows in it is the
// framework's own admission to check.
func (m *machineActs) team(ctx context.Context, teamID string) (orgTeam, bool) {
	source, err := os.ReadFile(filepath.Join(m.directory, orgDefinitionFile))
	if err != nil {
		m.logf("machine act: %v", err)
		return orgTeam{}, false
	}
	definition, err := standingOrgDefinition(ctx, m.framework, source)
	if err != nil {
		m.logf("machine act: the organisation's definition in %s could not be read: %v", m.directory, err)
		return orgTeam{}, false
	}
	for _, team := range definition.Teams {
		if team.TeamID == teamID {
			return team, true
		}
	}
	m.logf("machine act: %s in %s declares no team %s", orgDefinitionFile, m.directory, teamID)
	return orgTeam{}, false
}

// The framework's refusals of a start before it creates anything, as the
// act's refusals.
var machineActStartRefusals = map[string]string{
	"E_SOUL_UNKNOWN": awid.MachineActSoulUnknown, "E_UNKNOWN_AGENT": awid.MachineActSoulUnknown, "E_SOUL_AMBIGUOUS": awid.MachineActSoulUnknown,
	"E_UNSUPPORTED_HARNESS": awid.MachineActHarnessUnsupported, "E_HARNESS_UNAVAILABLE": awid.MachineActHarnessUnsupported,
	"E_TEAM_UNKNOWN": awid.MachineActTeamNotAllowed, "E_TEAM_NOT_ELIGIBLE": awid.MachineActTeamNotAllowed,
	"E_TEAM_MEMBERSHIP": awid.MachineActTeamNotAllowed, "E_TEAM_ADMIN": awid.MachineActTeamNotAllowed,
	"E_INSTANCE_NAME_TAKEN": awid.MachineActNameTaken, "E_INSTANCE_NAME_INVALID": awid.MachineActNameTaken,
}

// startAgent starts the agent the act names: a new one with the framework's
// spawn, or, when it is the owner's here already (theirs), in that team with
// that soul and harness, and it is stopped, with the framework's start. It never
// takes over a home another machine, person, team, soul or harness holds.
func (m *machineActs) startAgent(ctx context.Context, act *awid.MachineAct, given signedMachineAct) awid.MachineActAnswer {
	// Who: the act's owner, a member of the act's team now.
	if _, check := m.ownerMembership(ctx, act, given.Membership); check != "" {
		return awid.MachineActAnswer{Outcome: awid.MachineActRefused, Code: awid.MachineActTeamNotAllowed, Check: check}
	}
	// Where: the organisation's directory, which a machine nobody has sat at
	// makes for itself.
	if code := m.startDirectory(act); code != "" {
		return ran(awid.MachineActRefused, code)
	}
	// The framework's start asks this client who the person is: the act is
	// handed to it in a file of the machine's own, for the run alone.
	handed, err := m.hand(act, given)
	if err != nil {
		m.logf("machine act %s: the act could not be handed to the start: %v", act.RequestID, err)
		return ran(awid.MachineActFailed, machineActNotLaunched)
	}
	defer os.Remove(handed)
	defer os.Remove(seatRefusalPath(handed))
	return ran(m.startMembersAgent(ctx, act, handed))
}

// startDirectory settles the directory a proved member's start runs in, and
// returns the code of why there is none. A machine whose record names no
// directory, or the one it made itself, has machineStartDirectory make it or
// add the act's team to it, and records it. A directory a
// person recorded elsewhere is used as it is.
func (m *machineActs) startDirectory(act *awid.MachineAct) string {
	teamID := act.String("team_id")
	if m.directory != "" {
		domain, _, err := awid.ParseTeamID(teamID)
		home, homeErr := os.UserHomeDir()
		if err != nil || homeErr != nil {
			return ""
		}
		label, _, _ := strings.Cut(domain, ".")
		made, err := os.Stat(filepath.Join(home, label))
		recorded, recordedErr := os.Stat(m.directory)
		if err != nil || recordedErr != nil || !os.SameFile(made, recorded) {
			return ""
		}
	}
	directory, _, err := machineStartDirectory(teamID)
	var refused *refusal
	if errors.As(err, &refused) {
		m.logf("machine act %s: %v", act.RequestID, err)
		return refused.code
	}
	if err != nil {
		m.logf("machine act %s: no directory to start %s in: %v", act.RequestID, teamID, err)
		return codeMachineStartDirectory
	}
	if directory, err = filepath.EvalSymlinks(directory); err != nil {
		m.logf("machine act %s: %v", act.RequestID, err)
		return codeMachineStartDirectory
	}
	if directory != m.directory {
		if m.record != nil {
			if err := m.record(directory); err != nil {
				m.logf("machine act %s: %s could not be recorded as this machine's directory: %v", act.RequestID, directory, err)
				return codeMachineStartDirectory
			}
		}
		m.directory = directory
	}
	return ""
}

// machineMadeDefinition reports whether the definition in directory is one
// that this machine may add a team to (untouchedDefinition).
func machineMadeDefinition(directory string) bool {
	held, err := os.ReadFile(filepath.Join(directory, orgDefinitionFile))
	if err != nil {
		return false
	}
	var file struct {
		Organization string `yaml:"organization"`
	}
	if yaml.Unmarshal(held, &file) != nil {
		return false
	}
	label, _, _ := strings.Cut(file.Organization, ".")
	return untouchedDefinition(held, label, file.Organization) != nil
}

// startMembersAgent starts the agent of an act whose owner is proved a
// member of its team.
func (m *machineActs) startMembersAgent(ctx context.Context, act *awid.MachineAct, handed string) (string, string) {
	name, soul, harness, teamID := act.String("name"), act.String("soul"), act.String("harness"), act.String("team_id")
	team, ok := m.team(ctx, teamID)
	if !ok {
		return awid.MachineActRefused, awid.MachineActTeamNotAllowed
	}
	existing, ok := m.agent(ctx, name)
	if !ok {
		return awid.MachineActFailed, machineActUnanswered
	}
	if (existing == nil || existing.Kept != nil) && slices.ContainsFunc(team.PermanentAgents, func(agent orgPermanentAgent) bool { return agent.Name == name }) {
		// The name is a permanent agent's that has no home here. A spawn
		// would make an ordinary agent under it.
		return awid.MachineActRefused, awid.MachineActNameTaken
	}
	if existing != nil && existing.Kept != nil {
		// A home the framework kept holds the name. The machine clears it
		// only when it is the home of a start of its own that did not
		// complete, and only by the framework's own retire of the very
		// home it checked: the checks are made on the marker the retire's
		// plan shows, and the retire is applied with that plan's revision,
		// so a home that took the name since is not the one retired.
		// Anything but the receipt of that retire leaves the home as it
		// is: nothing else is run, and what holds the name is said.
		revision, marker, planned := m.retirePlan(ctx, name)
		if !planned || marker == nil || !m.ownFailedStart(name, marker, act.Machine) {
			return awid.MachineActRefused, awid.MachineActNameTaken
		}
		if !m.retireKept(ctx, name, revision, act.RequestID) {
			if held, _ := m.agent(ctx, name); held != nil && held.Kept != nil {
				return awid.MachineActFailed, heldBy(held.Kept)
			}
			return awid.MachineActFailed, machineActUnanswered
		}
		existing = nil
	}
	if existing == nil {
		// No home of that name: no record of one kept is of any use.
		if err := os.Remove(m.keptPath(name)); err != nil && !os.IsNotExist(err) {
			m.logf("machine act: %v", err)
		}
	}
	var started frameworkAnswer
	spawned := existing == nil
	if !spawned {
		if existing.Soul != soul[strings.LastIndex(soul, "/")+1:] || existing.Harness != harness {
			return awid.MachineActRefused, awid.MachineActNameTaken
		}
		if theirs, known := m.theirs(ctx, existing, act, teamID); !known {
			return awid.MachineActFailed, awid.MachineActStatusUnavailable
		} else if !theirs {
			return awid.MachineActRefused, awid.MachineActNameTaken
		}
	}
	switch {
	case spawned:
		// The request_id is the framework's idempotency key: a spawn
		// interrupted before its answer is not made twice.
		started = m.runFramework(ctx, "spawn", soul, "--name", name, "--harness", harness, "--team", team.Name, "--idempotency-key", act.RequestID, "--owner-act", handed, "--json")
	case existing.Running == nil:
		return awid.MachineActFailed, machineActUnanswered
	case *existing.Running:
		return awid.MachineActRefused, awid.MachineActAlreadyRunning
	default:
		started = m.runFramework(ctx, "start", name, "--json")
	}
	// What says the session runs: a spawn's answer says whether it launched
	// what it made, and a start's, which is given only for a session it
	// started, says when.
	var result struct {
		Launched  bool   `json:"launched"`
		StartedAt string `json:"startedAt"`
	}
	// What a start that failed left: a home the framework kept is recorded
	// as this start's, for the start of that name that clears it.
	// The home is this start's only by the framework's marker in it, which
	// names the start that left it by the key the start was given, this
	// act's request id: a home of that name kept by another start, before
	// this one or in its place, is not recorded.
	var left *keptHome
	var looked bool
	if started.Error != nil && existing == nil {
		var listed *agentHere
		if listed, looked = m.agent(ctx, name); looked && listed != nil && listed.Kept != nil && listed.Kept.Instance == name && listed.Kept.leftBy(act.RequestID) {
			left = listed.Kept
			if err := m.keepHome(act.RequestID, name, left); err != nil {
				m.logf("machine act: the home %s kept is not recorded: %v", name, err)
			}
		}
		looked = looked && listed == nil
	}
	switch {
	case started.Error != nil && machineActStartRefusals[started.Error.Code] != "":
		return awid.MachineActRefused, machineActStartRefusals[started.Error.Code]
	case started.Error != nil && existing == nil && leftSeatRefusal(handed):
		// The seat's accept said why it was not admitted: that code, when
		// it is one a start's answer carries, and nothing else it left.
		switch code, _ := seatLeft(handed); {
		case machineActSeatRefusal(code):
			return awid.MachineActRefused, code
		case code == machineActSeatUnsettled:
			return awid.MachineActFailed, code
		}
		return awid.MachineActFailed, machineActStartUnexplained
	case left != nil:
		return awid.MachineActFailed, heldBy(left)
	case looked && started.Error.Code == "E_REQUIRED_HOOK_FAILED":
		// A hook of the start failed and the framework took the start
		// back whole. A status that could not be read tells nothing: then
		// the framework's code stands.
		return awid.MachineActFailed, machineActStartLeftNothing
	case started.Error != nil:
		return failedBy(started.Error.Code)
	case !started.OK || json.Unmarshal(started.Result, &result) != nil || (!spawned && result.StartedAt == ""):
		return awid.MachineActFailed, machineActUnanswered
	case spawned && !result.Launched:
		return awid.MachineActFailed, machineActNotLaunched
	}
	return awid.MachineActStarted, ""
}

// stopAgent stops the agent the act names with the framework's stop, when
// it is the owner's here in that team (theirs). One that is down is not running, and
// is stopped all the same: the framework records it, so that nothing starts the
// agent again but a start.
func (m *machineActs) stopAgent(ctx context.Context, act *awid.MachineAct) (string, string) {
	name, teamID := act.String("name"), act.String("team_id")
	if m.directory == "" {
		return awid.MachineActRefused, awid.MachineActNoOrganizationDirectory
	}
	if _, ok := m.team(ctx, teamID); !ok {
		return awid.MachineActRefused, awid.MachineActTeamNotAllowed
	}
	existing, ok := m.agent(ctx, name)
	if !ok {
		return awid.MachineActFailed, machineActUnanswered
	}
	if existing == nil {
		return awid.MachineActRefused, awid.MachineActNotRunning
	}
	if theirs, known := m.theirs(ctx, existing, act, teamID); !known {
		return awid.MachineActFailed, awid.MachineActStatusUnavailable
	} else if !theirs {
		return awid.MachineActRefused, awid.MachineActNotRunning
	}
	stopped := m.runFramework(ctx, "stop", name, "--json")
	var receipt struct {
		Results []struct {
			Instance    string `json:"instance"`
			OK          bool   `json:"ok"`
			Stopped     bool   `json:"stopped"`
			AlreadyIdle bool   `json:"alreadyIdle"`
			Code        string `json:"code"`
		} `json:"results"`
	}
	switch {
	case stopped.Error != nil && stopped.Error.Code == "E_SESSION_UNKNOWN":
		return awid.MachineActRefused, awid.MachineActNotRunning
	case stopped.Error != nil:
		return failedBy(stopped.Error.Code)
	case !stopped.OK || json.Unmarshal(stopped.Result, &receipt) != nil:
		return awid.MachineActFailed, machineActUnanswered
	}
	for _, row := range receipt.Results {
		if row.Instance != name {
			continue
		}
		switch {
		case row.OK && row.Stopped:
			return awid.MachineActStopped, ""
		case row.OK && row.AlreadyIdle:
			return awid.MachineActRefused, awid.MachineActNotRunning
		}
		return failedBy(row.Code)
	}
	return awid.MachineActFailed, machineActUnanswered
}

// failedBy is a failure by the framework's own code, when it gave one an
// answer can carry.
func failedBy(code string) (string, string) {
	if !awid.ValidMachineActCode(code) {
		return awid.MachineActFailed, machineActUnanswered
	}
	return awid.MachineActFailed, code
}

// machineDescribed is what the framework said the machine runs and offers,
// as a describe's body or the code of why there is none, and when it said so.
type machineDescribed struct {
	body []byte
	code string
	at   time.Time
}

// machineDescribeEvery is how often, at most, a describe reads the framework
// for one owner: sooner, it seals what was last read.
const machineDescribeEvery = time.Second

// describe answers what the machine runs and offers, sealed to the act's
// reply_key and bound to this act. It reads the framework and runs nothing.
func (m *machineActs) describe(ctx context.Context, act *awid.MachineAct) awid.MachineActAnswer {
	replyKey, err := act.ReplyKey()
	if err != nil {
		return ran(awid.MachineActRefused, awid.MachineActMalformed)
	}
	last, read := m.described[act.Owner]
	if !read || m.now().Sub(last.at) >= machineDescribeEvery {
		last = machineDescribed{at: m.now()}
		last.body, last.code = m.description(ctx, act)
		if m.described == nil {
			m.described = map[string]machineDescribed{}
		}
		m.described[act.Owner] = last
	}
	if last.code != "" {
		return ran(awid.MachineActFailed, last.code)
	}
	sealed, err := awid.SealMachineAct(replyKey, awid.MachineActSeal{ToPage: true, Machine: act.Machine, Owner: act.Owner, Act: act.Act, RequestID: act.RequestID}, last.body)
	if err != nil {
		return ran(awid.MachineActRefused, strictjson.Code(err))
	}
	return awid.MachineActAnswer{Outcome: awid.MachineActAnswered, Sealed: sealed}
}

// description is the body of a describe, as canonical JSON: the agents in the
// organisation's directory that the act's owner starts and stops here, and
// the souls the framework offers there, each with the harnesses it can start. Or the code
// of why it cannot be given: what could not be read is never an empty list.
func (m *machineActs) description(ctx context.Context, act *awid.MachineAct) ([]byte, string) {
	body := map[string]any{"agents": []any{}, "souls": []any{}}
	if m.directory == "" {
		body["reason"] = awid.MachineActNoOrganizationDirectory
	} else {
		found, ok := m.agents(ctx)
		if !ok {
			return nil, awid.MachineActStatusUnavailable
		}
		agents := []any{}
		for _, agent := range found {
			teamID := agent.CapabilityMeta.Messaging.Binding.Team.ID
			if agent.permanent() {
				teamID = agent.CapabilityMeta.Messaging.Binding.TeamID
			}
			theirs, known := m.lately(ctx, &agent, act, teamID)
			if known && !theirs {
				continue
			}
			if !known || agent.Running == nil {
				return nil, awid.MachineActStatusUnavailable
			}
			agents = append(agents, map[string]any{"name": agent.Instance, "soul": agent.Soul, "harness": agent.Harness, "team_id": teamID, "running": *agent.Running})
		}
		souls, ok := m.souls(ctx)
		if !ok {
			return nil, awid.MachineActStatusUnavailable
		}
		body["agents"], body["souls"] = agents, souls
	}
	text, err := strictjson.Canonical(body)
	if err != nil {
		m.logf("machine act: what the framework lists cannot be described: %v", err)
		return nil, awid.MachineActStatusUnavailable
	}
	if len(text) > awid.MachineActSealedMax {
		return nil, awid.MachineActTooLarge
	}
	return text, ""
}

// launchRefusal reports whether code is the framework's refusal of a launch
// itself: of its harness, its launch configuration, the command it would
// run or the model it names.
func launchRefusal(code string) bool {
	return strings.HasPrefix(code, "E_LAUNCH_") || slices.Contains([]string{"E_HARNESS_UNAVAILABLE", "E_UNSUPPORTED_HARNESS", "E_MODEL_UNKNOWN", "E_CLAUDE_CONFIG_REMOVED"}, code)
}

// souls is the souls the framework offers in the organisation's directory,
// by name, each with the teams that offer it there and the harnesses a start
// of it takes here, as the framework's own preview of that start says: so
// none is offered that a start would refuse.
func (m *machineActs) souls(ctx context.Context) ([]any, bool) {
	ctx, cancel := context.WithTimeout(ctx, machineActRunLimit)
	defer cancel()
	var kernel struct {
		Harnesses []string `json:"harnesses"`
	}
	stdout, _, _, err := captureFramework(ctx, m.framework, m.directory, nil, "--version", "--json")
	if err != nil || json.Unmarshal(stdout, &kernel) != nil {
		return nil, false
	}
	var offered struct {
		Souls []struct {
			Name  string `json:"name"`
			Teams []struct {
				Team string `json:"team"`
			} `json:"teams"`
			Launch struct {
				Effective struct {
					Harness string `json:"harness"`
				} `json:"effective"`
			} `json:"launch"`
		} `json:"souls"`
	}
	listed := m.runFramework(ctx, "souls", "--json")
	if !listed.OK || json.Unmarshal(listed.Result, &offered) != nil {
		return nil, false
	}
	sort.Slice(offered.Souls, func(i, j int) bool { return offered.Souls[i].Name < offered.Souls[j].Name })
	souls := []any{}
	for _, soul := range offered.Souls {
		// A soul no team offers cannot be started: it is not listed.
		if len(soul.Teams) == 0 {
			continue
		}
		// Every harness a start of the soul takes here, the soul's own
		// first. The framework says which: its preview of the spawn a start
		// makes is the same selection and the same look for the command it
		// would run, a launch configuration's included, and it makes
		// nothing. Whether a harness's vendor is signed in is
		// harness.login.status's to say.
		harnesses, own := []any{}, soul.Launch.Effective.Harness
		if slices.Contains(kernel.Harnesses, own) {
			others := slices.DeleteFunc(slices.Clone(kernel.Harnesses), func(harness string) bool { return harness == own })
			for _, harness := range append([]string{own}, others...) {
				// Only the framework's word leaves a harness out: its
				// refusal of this launch. A preview that did not answer in
				// time, or failed for another reason, says nothing of the
				// harness, so nothing is described and no more are asked.
				preview := m.runFramework(ctx, "spawn", soul.Name, "--harness", harness, "--preview", "--json")
				switch {
				case ctx.Err() != nil:
					return nil, false
				case preview.OK:
					harnesses = append(harnesses, harness)
				case preview.Error == nil || !launchRefusal(preview.Error.Code):
					return nil, false
				}
			}
		}
		teams := []any{}
		for _, team := range soul.Teams {
			teams = append(teams, team.Team)
		}
		sort.Slice(teams, func(i, j int) bool { return teams[i].(string) < teams[j].(string) })
		souls = append(souls, map[string]any{"soul": soul.Name, "harnesses": harnesses, "team_ids": teams})
	}
	return souls, true
}

// The checks of an owner's membership that are the machine's own to name;
// the others are the codes of the certificate's and the handback's checks
// (awid.MembershipHandbackCode, awid.CurrentTeamCertificateCode).
const (
	machineActMembershipMissing = "membership_missing"
	machineActOwnerNotCurrent   = "owner_not_current"
	machineActMachineNotCurrent = "machine_not_current"
)

// ownerMembership proves the act's owner a member of the act's team now,
// from membership, the certificate the service gave with the act, and
// returns it as the artifact a seat's start pins. Nothing the service says
// is believed: the certificate is for exactly this team and
// names the owner globally; its member key is the owner's current key, by
// the status of the machine's own chain, read now at its registry, which an
// owner whose ID is revoked fails though the certificate still reads active;
// the certificate is registered, unrevoked and under the team's current key,
// by its public status, read now at the team's registry; and the machine
// still answers to that owner. check names the first that fails.
func (m *machineActs) ownerMembership(ctx context.Context, act *awid.MachineAct, membership string) (artifact []byte, check string) {
	teamID := act.String("team_id")
	failed := func(check string, err error) ([]byte, string) {
		m.logf("machine act %s: %s is not proved a member of %s (%s): %v", act.RequestID, act.Owner, teamID, check, err)
		return nil, check
	}
	if membership == "" {
		return failed(machineActMembershipMissing, errors.New("the service gave no certificate with the act"))
	}
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return failed(string(awid.MembershipHandbackMismatch), err)
	}
	claimed, err := awid.DecodeTeamCertificateHeader(strings.TrimSpace(membership))
	if err != nil {
		return failed(string(awid.MembershipHandbackInvalid), err)
	}
	self, err := loadStandingIdentity(m.home, m.resolver)
	if err != nil {
		return failed(machineActMachineNotCurrent, err)
	}
	// The team's registry is the one its domain names, or, when it names
	// none, the machine's own.
	pin, err := registrysel.DomainRegistry(ctx, m.resolver, domain, self.record.RegistryURL)
	if err != nil {
		return failed(string(awid.CurrentCertificateUnavailable), err)
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return failed(machineActMachineNotCurrent, err)
	}
	b := seatBinding{
		Issuer: seatBindingIssuer{IdentityHome: m.home.Root, ID: self.id, Domain: chain.Leaf().Domain(), RegistryURL: self.record.RegistryURL, DIDKey: self.record.DID},
		Person: act.Owner,
		Team:   seatBindingTeam{ID: teamID, Namespace: domain, Name: name, RegistryURL: pin},
	}
	sum := sha256.Sum256([]byte(membership))
	handback := awid.MembershipHandback{RegistryURL: pin, TeamID: teamID, CertificateID: claimed.CertificateID, CertificateSHA256: hex.EncodeToString(sum[:]), Certificate: membership}
	// The member key is read only to be checked as the owner's current key.
	cert, err := handback.Check(awid.ExpectedMembership{RegistryURL: pin, TeamID: teamID, PersonDIDAW: act.Owner, PersonDIDKey: claimed.MemberDIDKey})
	var refused *awid.MembershipHandbackError
	if errors.As(err, &refused) {
		return failed(string(refused.Code), err)
	} else if err != nil {
		return failed(string(awid.MembershipHandbackInvalid), err)
	}
	machine, err := readBoundMachine(b.Issuer, act.Owner)
	if err != nil {
		return failed(machineActMachineNotCurrent, err)
	}
	read, err := readSeatEvidence(ctx, b, machine.self.chain, machine.subject(), boundMembership{handback: handback, cert: cert}, m.resolver)
	if err != nil {
		return failed(string(awid.CurrentCertificateUnavailable), err)
	}
	if _, err := checkSeatBindingPerson(b.Issuer.Domain, act.Owner, cert.MemberDIDKey, read.status); err != nil {
		return failed(machineActOwnerNotCurrent, err)
	}
	if err := awid.CheckTeamCertificateStatus(awid.CurrentTeamCertificateCheck{RegistryURL: pin, Certificate: cert}, read.membership, read.membershipErr); err != nil {
		var current *awid.CurrentTeamCertificateError
		if errors.As(err, &current) {
			return failed(string(current.Code), err)
		}
		return failed(string(awid.CurrentCertificateUnavailable), err)
	}
	if _, err := machine.check(b.Issuer, act.Owner, read.status); err != nil {
		return failed(machineActMachineNotCurrent, err)
	}
	artifact, err = exportArtifact(handback)
	if err != nil {
		return failed(string(awid.MembershipHandbackInvalid), err)
	}
	return artifact, ""
}
