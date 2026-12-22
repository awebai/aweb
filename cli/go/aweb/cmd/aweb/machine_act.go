package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
// (docs/machine-act.md; aweb-aein.5). The service that carries an act holds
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
)

// signedMachineAct is an act as the service carries it: the canonical JSON
// its owner signed, and the signature.
type signedMachineAct struct {
	Act       string `json:"act"`
	Signature string `json:"signature"`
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
// has passed. It returns the outcome, and the code of a refusal or failure.
var machineActRuns = map[string]func(*machineActs, context.Context, *awid.MachineAct) (string, string){
	"agent.start": (*machineActs).startAgent,
	"agent.stop":  (*machineActs).stopAgent,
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
	answer := awid.MachineActAnswer{ActSHA256: awid.MachineActSHA256(signing), Machine: self.id}
	sign := func(outcome, code string) (signedAnswer, error) {
		answer.Outcome, answer.Code, answer.AnsweredAt = outcome, code, m.now().UTC().Format("2006-01-02T15:04:05Z")
		text, signature, err := awid.SignMachineActAnswer(self.key, answer)
		return signedAnswer{Answer: text, Signature: signature}, err
	}
	refuse := func(code string) (signedAnswer, bool, error) {
		refused, err := sign(awid.MachineActRefused, code)
		return refused, false, err
	}
	// The act's own shape, before anything else is read.
	act, err := awid.ReadMachineAct(signing)
	if err != nil {
		return refuse(strictjson.Code(err))
	}
	answer.RequestID = act.RequestID
	if act.Machine != self.id {
		return refuse(awid.MachineActNotThisMachine)
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return signedAnswer{}, false, err
	}
	// The person in the machine's own installed certificate: its parent.
	if parent := chain.Leaf().Parent(); chain.Leaf().ID() != self.id || parent.Kind() != awid.IDParentKindIdentity || parent.ID() != act.Owner {
		return refuse(awid.MachineActNotTheOwner)
	}
	if err := act.CheckWindow(m.now()); err != nil {
		return refuse(strictjson.Code(err))
	}
	ownerKey, err := m.ownerKey(ctx, self.record.RegistryURL, act.Owner)
	if err != nil {
		m.logf("machine act %s: the owner's key could not be read: %v", act.RequestID, err)
		return refuse(awid.MachineActOwnerKeyUnavailable)
	}
	if err := act.VerifySignature(ownerKey, signed.Signature); err != nil {
		return refuse(strictjson.Code(err))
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
		kept, err := m.keep(act, record, sign, awid.MachineActFailed, machineActInterrupted)
		return kept, false, err
	}
	outcome, code := machineActRuns[act.Act](m, ctx, act)
	m.logf("machine act %s: %s %s %s", act.RequestID, act.Act, outcome, code)
	kept, err := m.keep(act, record, sign, outcome, code)
	return kept, false, err
}

// keep signs the answer to act and keeps it in the act's record.
func (m *machineActs) keep(act *awid.MachineAct, record seenMachineAct, sign func(string, string) (signedAnswer, error), outcome, code string) (signedAnswer, error) {
	answer, err := sign(outcome, code)
	if err != nil {
		return signedAnswer{}, err
	}
	record.Answer = &answer
	return answer, m.write(act.RequestID, record)
}

// ownerKey is the current key of the owner id, read at the machine's
// registry, or one read there less than machineActOwnerKeyKept ago.
func (m *machineActs) ownerKey(ctx context.Context, registryURL, id string) (string, error) {
	if kept, ok := m.keys[id]; ok && m.now().Sub(kept.readAt) < machineActOwnerKeyKept {
		return kept.didKey, nil
	}
	client, err := registrysel.Client(m.resolver, registryURL)
	if err != nil {
		return "", err
	}
	resolution, err := client.ResolveKeyAt(ctx, registryURL, id)
	if err != nil {
		return "", err
	}
	if resolution.CurrentDIDKey == "" {
		return "", fmt.Errorf("the registry names no current key for %s", id)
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

// agentHere is what the framework's status says of one agent.
type agentHere struct {
	Instance       string `json:"instance"`
	Soul           string `json:"agent"`
	Harness        string `json:"harness"`
	Running        *bool  `json:"running"`
	CapabilityMeta struct {
		Messaging struct {
			Binding struct {
				Issuer struct {
					ID string `json:"id"`
				} `json:"issuer"`
				Team struct {
					ID string `json:"id"`
				} `json:"team"`
			} `json:"binding"`
		} `json:"aweb.messaging"`
	} `json:"capabilityMeta"`
}

// agent is the agent called name in the organisation's directory, if the
// framework's status lists one; ok is false when the status could not be
// read.
func (m *machineActs) agent(ctx context.Context, name string) (found *agentHere, ok bool) {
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
		for _, instance := range agent.Instances {
			if instance.Instance == name {
				return &instance, true
			}
		}
	}
	return nil, true
}

// teamLabel is the framework's name, in the organisation's directory, for
// the team teamID: the team must be one its aweb-org.yaml declares. What the
// owner's standing allows in it is the framework's own admission to check.
func (m *machineActs) teamLabel(ctx context.Context, teamID string) (string, bool) {
	source, err := os.ReadFile(filepath.Join(m.directory, orgDefinitionFile))
	if err != nil {
		m.logf("machine act: %v", err)
		return "", false
	}
	definition, _, err := orgDefinitionOf(ctx, m.framework, source)
	if err != nil || definition == nil {
		m.logf("machine act: the organisation's definition in %s could not be read: %v", m.directory, err)
		return "", false
	}
	for _, team := range definition.Teams {
		if team.TeamID == teamID {
			return team.Name, true
		}
	}
	m.logf("machine act: %s in %s declares no team %s", orgDefinitionFile, m.directory, teamID)
	return "", false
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
// spawn, or, when this machine already started it in that team with that
// soul and harness and it is stopped, with the framework's start. It never
// takes over a home another machine, team, soul or harness holds.
func (m *machineActs) startAgent(ctx context.Context, act *awid.MachineAct) (string, string) {
	name, soul, harness, teamID := act.String("name"), act.String("soul"), act.String("harness"), act.String("team_id")
	label, ok := m.teamLabel(ctx, teamID)
	if !ok {
		return awid.MachineActRefused, awid.MachineActTeamNotAllowed
	}
	existing, ok := m.agent(ctx, name)
	if !ok {
		return awid.MachineActFailed, machineActUnanswered
	}
	var started frameworkAnswer
	switch {
	case existing == nil:
		// The request_id is the framework's idempotency key: a spawn
		// interrupted before its answer is not made twice.
		started = m.runFramework(ctx, "spawn", soul, "--name", name, "--harness", harness, "--team", label, "--idempotency-key", act.RequestID, "--json")
	case existing.CapabilityMeta.Messaging.Binding.Issuer.ID != act.Machine || existing.CapabilityMeta.Messaging.Binding.Team.ID != teamID ||
		existing.Soul != soul[strings.LastIndex(soul, "/")+1:] || existing.Harness != harness:
		return awid.MachineActRefused, awid.MachineActNameTaken
	case existing.Running == nil:
		return awid.MachineActFailed, machineActUnanswered
	case *existing.Running:
		return awid.MachineActRefused, awid.MachineActAlreadyRunning
	default:
		started = m.runFramework(ctx, "start", name, "--json")
	}
	var result struct {
		Launched bool `json:"launched"`
	}
	switch {
	case started.Error != nil && machineActStartRefusals[started.Error.Code] != "":
		return awid.MachineActRefused, machineActStartRefusals[started.Error.Code]
	case started.Error != nil:
		return failedBy(started.Error.Code)
	case !started.OK || json.Unmarshal(started.Result, &result) != nil:
		return awid.MachineActFailed, machineActUnanswered
	case !result.Launched:
		return awid.MachineActFailed, machineActNotLaunched
	}
	return awid.MachineActStarted, ""
}

// stopAgent stops the agent the act names with the framework's stop, when
// this machine started it in that team and it runs.
func (m *machineActs) stopAgent(ctx context.Context, act *awid.MachineAct) (string, string) {
	name, teamID := act.String("name"), act.String("team_id")
	if _, ok := m.teamLabel(ctx, teamID); !ok {
		return awid.MachineActRefused, awid.MachineActTeamNotAllowed
	}
	existing, ok := m.agent(ctx, name)
	if !ok {
		return awid.MachineActFailed, machineActUnanswered
	}
	if existing == nil || existing.CapabilityMeta.Messaging.Binding.Issuer.ID != act.Machine || existing.CapabilityMeta.Messaging.Binding.Team.ID != teamID ||
		(existing.Running != nil && !*existing.Running) {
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

var machineActFrameworkCode = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

// failedBy is a failure by the framework's own code, when it gave one an
// answer can carry.
func failedBy(code string) (string, string) {
	if !machineActFrameworkCode.MatchString(code) {
		return awid.MachineActFailed, machineActUnanswered
	}
	return awid.MachineActFailed, code
}
