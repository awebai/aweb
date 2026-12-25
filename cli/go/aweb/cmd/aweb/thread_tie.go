package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// An agent is tied to its thread (docs/mail-and-chat.md, "An agent tied to
// a thread"). The framework's spawn records the tie in the agent's own
// record (instance.json `forThread`), and the soul's word on top-level
// threads (`topLevelThreads`, and `teamTopLevelThreads`: the souls of the
// agent's team that hold them). The client reads that record when it sends:
// a new thread with the person has a parent (thread_needs_parent), and a
// resolve waits for the agents that still work for the thread (open_agents).

const (
	codeThreadNeedsParent           = "thread_needs_parent"
	codeOpenAgents                  = "open_agents"
	codeAgentsCheckUnavailable      = "agents_check_unavailable"
	agentLinePrefix                 = "agent: "
	taskLinePrefix                  = "task: "
	agentRecordFile                 = "instance.json"
	agentSeatDir                    = ".aweb-standing-seat"
	maxAgentLineDoingRunes          = maxStartingTitleRunes
	liveStateWorking, liveStateIdle = "working", "idle"
	liveStateStopped                = "stopped"
	liveStateFailed                 = "failed"
)

// agentRecord is what the client reads of an agent's own record: the
// instance.json of the home that its seat is in.
type agentRecord struct {
	Instance string `json:"instance"`
	// Agent is the name of the agent's soul.
	Agent     string `json:"agent"`
	Home      string `json:"home"`
	Workspace struct {
		Deployment string `json:"deployment"`
		Soul       struct {
			// RepoKey is the soul's repository, <host>/<path>, and
			// QualifiedName the <package>/<soul> of a package's soul only.
			RepoKey       string `json:"repoKey"`
			QualifiedName string `json:"qualifiedName"`
		} `json:"soul"`
	} `json:"workspace"`
	// Launch is what the agent was started with: the name of a launch
	// configuration of the machine ("": none), and whether it had it only as
	// the machine's default.
	Launch struct {
		Config  string `json:"launchConfig"`
		Default bool   `json:"launchConfigDefault"`
	} `json:"launch"`
	// DefaultTeam is the agent's team, by its name in the organisation's file.
	DefaultTeam struct {
		Label string `json:"label"`
	} `json:"defaultTeam"`
	// TopLevelThreads is the soul's `threads.topLevel`, recorded only when
	// the soul has the key: nil is not known, never false.
	TopLevelThreads *bool `json:"topLevelThreads"`
	// TeamTopLevelThreads is the souls of the agent's team whose
	// `threads.topLevel` is true; nil when nothing is recorded.
	TeamTopLevelThreads []string `json:"teamTopLevelThreads"`
	// ParentInstance is the agent that this one works under, and SpawnedBy
	// the agent whose session started it: "" is none.
	ParentInstance string `json:"parentInstance"`
	SpawnedBy      struct {
		Instance string `json:"instance"`
	} `json:"spawnedBy"`
	// ForThread is the thread that the agent was started for. With
	// OpensThread it opens its own thread under that one.
	ForThread struct {
		ConversationID string `json:"conversationId"`
		OpensThread    bool   `json:"opensThread"`
	} `json:"forThread"`
}

// agentRecordOf is the record of the agent whose seat home is home, or nil
// when it has none: an identity home that is no agent's seat, a home with
// no record, or a record of another home. Only a record that is there and
// cannot be read is an error.
func agentRecordOf(home standinghome.Home) (*agentRecord, error) {
	root := strings.TrimSpace(home.Root)
	if root == "" || filepath.Base(root) != agentSeatDir {
		return nil, nil
	}
	instanceHome := filepath.Dir(root)
	data, err := os.ReadFile(filepath.Join(instanceHome, agentRecordFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the agent's record: %w", err)
	}
	var record agentRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("read the agent's record %s: %w", filepath.Join(instanceHome, agentRecordFile), err)
	}
	if record.Home != "" && filepath.Clean(record.Home) != filepath.Clean(instanceHome) {
		return nil, nil
	}
	return &record, nil
}

// isOf tells whether the agent is of soul, as the organisation's file names
// it: <soul>, or <repository>/<soul>.
func (r *agentRecord) isOf(soul string) bool {
	qualified := r.Workspace.Soul.QualifiedName
	if qualified == "" {
		qualified = path.Base(r.Workspace.Soul.RepoKey) + "/" + r.Agent
	}
	return soul == qualified || soul == path.Base(qualified)
}

// coordinators is the souls that the agent must ask for a parent, or nil
// when its new threads with the person need none: only a soul that says
// `threads: { topLevel: false }`, in a team that has a soul that holds
// top-level threads, needs a parent. No record, no key, or true: none.
func (r *agentRecord) coordinators() []string {
	if r == nil || r.TopLevelThreads == nil || *r.TopLevelThreads {
		return nil
	}
	var souls []string
	for _, soul := range r.TeamTopLevelThreads {
		if soul = strings.TrimSpace(soul); soul != "" {
			souls = append(souls, soul)
		}
	}
	sort.Strings(souls)
	return souls
}

// threadNeedsParentRefusal refuses a new thread with the person that has no
// parent, and names whom to ask for one.
func threadNeedsParentRefusal(coordinators []string) error {
	return refuse(codeThreadNeedsParent, "Your thread with the person needs its parent: --parent <conversation_id>. Ask your coordinator (%s) for it; nothing was sent", strings.Join(coordinators, ", "))
}

// ownParentRefusal is threadNeedsParentRefusal that names the parent itself,
// when the agent was started to open a thread under one, or else the agent's
// own coordinator: the agent that it works under, or with none the one that
// started it. An agent that a person started, under nobody, has none: the
// souls are named.
func (r *agentRecord) ownParentRefusal(coordinators []string) error {
	if parent := strings.TrimSpace(r.ForThread.ConversationID); r.ForThread.OpensThread && conversationUUID.MatchString(parent) {
		return refuse(codeThreadNeedsParent, "Your thread with the person needs its parent, the thread that you were started for: --parent %s; nothing was sent", parent)
	}
	own := firstNonEmpty(strings.TrimSpace(r.ParentInstance), strings.TrimSpace(r.SpawnedBy.Instance))
	if own == "" {
		return threadNeedsParentRefusal(coordinators)
	}
	return refuse(codeThreadNeedsParent, "Your thread with the person needs its parent: --parent <conversation_id>. Ask your coordinator, %s, for it; nothing was sent", own)
}

// checkNewThreadParent refuses a new thread with the person whose parent is
// none (parent "" or "none") when the agent's record says that it needs one
// (agentRecord.coordinators). isPerson tells whether the recipient is the
// person, and is asked only then: a mail of the person's own session, and of
// an identity that is its own person, is never refused. Where threads close by
// themselves the refusal names one agent (ownParentRefusal).
func checkNewThreadParent(ctx context.Context, c messaging, parent string, isPerson func() (bool, error)) error {
	if c.person != nil || (parent != "" && parent != "none") {
		return nil
	}
	record, err := agentRecordOf(c.Home)
	if err != nil {
		return err
	}
	coordinators := record.coordinators()
	if len(coordinators) == 0 {
		return nil
	}
	person, err := isPerson()
	if err != nil || !person {
		return err
	}
	if threadsClose(ctx, record.folder()) {
		return record.ownParentRefusal(coordinators)
	}
	return threadNeedsParentRefusal(coordinators)
}

// selfPerson is the person whom this agent answers to, from who (err: its
// read failed): its human_id, or "" for no person. A read that fails, and an
// answer that cannot tell, refuse with person_check_unavailable (exit 75),
// and nothing is sent. An identity that is its own person has no person to
// open a thread with as an agent: "".
func selfPerson(c messaging, who whoAnswer, readErr error) (string, error) {
	person, err := statePerson(who, readErr)
	var r *refusal
	if errors.As(err, &r) && r.code == codePersonCheckUnavailable {
		why := strings.TrimSpace(who.Outcome + " " + who.Reason)
		if readErr != nil {
			why = oneLineError(readErr)
		}
		return "", &refusal{code: codePersonCheckUnavailable, exit: exitParentCheckUnavailable,
			message: "the person you answer to could not be found now (" + why + "), so whether this new thread is with them cannot be checked; nothing was sent; run the command again"}
	}
	if err != nil || person == "" {
		return person, err
	}
	if self := c.identity(); self.stableID == person || self.did == person {
		return "", nil
	}
	return person, nil
}

// recipientIsPerson tells whether req, a new thread's mail whose recipient
// was named (nameMailRecipient), goes to person: by its stable ID, by a DID
// that is the person's stable ID or current key (key: "" when the team
// lists no such key), or by an alias, or an address of the team's domain,
// whose member is the person (member).
func recipientIsPerson(ctx context.Context, c messaging, req *awid.SendMessageRequest, person string, key func() (string, error), member func(context.Context, string) (string, error)) (bool, error) {
	if person == "" {
		return false, nil
	}
	stable, did := strings.TrimSpace(req.ToStableID), strings.TrimSpace(req.ToDID)
	if req.ConfirmedRecipient != nil {
		stable = firstNonEmpty(stable, strings.TrimSpace(req.ConfirmedRecipient.StableID))
		did = firstNonEmpty(did, strings.TrimSpace(req.ConfirmedRecipient.DID))
	}
	if stable != "" {
		return stable == person, nil
	}
	if did != "" {
		if did == person {
			return true, nil
		}
		personKey, err := key()
		if err != nil {
			return false, err
		}
		return personKey != "" && did == personKey, nil
	}
	name := strings.TrimSpace(req.ToAlias)
	if address := strings.TrimSpace(req.ToAddress); address != "" {
		domain, alias, ok := strings.Cut(address, "/")
		teamDomain, _, err := awid.ParseTeamID(c.Service.Team)
		if !ok || err != nil || !strings.EqualFold(strings.TrimSpace(domain), teamDomain) {
			return false, nil
		}
		name = strings.TrimSpace(alias)
	}
	if name == "" {
		return false, nil
	}
	stable, err := member(ctx, name)
	if err != nil {
		return false, err
	}
	return stable == person, nil
}

// newThreadIsWithPerson tells whether req, a new thread's mail of an agent
// whose recipient was named, goes to the person whom the agent answers to
// (selfPerson, recipientIsPerson).
func newThreadIsWithPerson(ctx context.Context, c messaging, req *awid.SendMessageRequest) (bool, error) {
	who, err := c.parentStatus.checkSelf(ctx, c.Home)
	person, err := selfPerson(c, who, err)
	if err != nil || person == "" {
		return false, err
	}
	key := func() (string, error) {
		key, err := personKey(ctx, c, person, "the mail")
		var r *refusal
		if errors.As(err, &r) && r.code == "person_not_in_team" {
			return "", nil
		}
		return key, err
	}
	return recipientIsPerson(ctx, c, req, person, key, teamMemberStableID(c))
}

// tiedAgent is an agent that works for a thread now: its name and its live
// state (working or idle).
type tiedAgent struct {
	Name      string `json:"name"`
	LiveState string `json:"liveState"`
}

// statusRow is what the client reads of a row of the framework's status.
type statusRow struct {
	Instance  string `json:"instance"`
	LiveState string `json:"liveState"`
	ForThread *struct {
		ConversationID string `json:"conversationId"`
	} `json:"forThread"`
	// Retire and RetirePending are there while a retire of the agent runs, or
	// is owed.
	Retire        json.RawMessage `json:"retire"`
	RetirePending json.RawMessage `json:"retirePending"`
	// SpawnInProgress is true while the agent's spawn is seen to run: its
	// live state is then "stopped", since it has no session yet.
	SpawnInProgress bool `json:"spawnInProgress"`
}

// retiring tells whether a retire of the row's agent runs or is owed: it
// works no more.
func (r statusRow) retiring() bool {
	there := func(raw json.RawMessage) bool { return len(raw) > 0 && string(raw) != "null" }
	return there(r.Retire) || there(r.RetirePending)
}

// tiedAgentsIn is the agents of rows that work for conversationID now (live
// state working or idle), but self, in the order of their names.
func tiedAgentsIn(rows []statusRow, conversationID, self string) []tiedAgent {
	var tied []tiedAgent
	for _, row := range rows {
		if row.ForThread == nil || row.ForThread.ConversationID != conversationID || row.Instance == "" || row.Instance == self {
			continue
		}
		if row.LiveState != liveStateWorking && row.LiveState != liveStateIdle {
			continue
		}
		tied = append(tied, tiedAgent{Name: row.Instance, LiveState: row.LiveState})
	}
	sort.Slice(tied, func(i, j int) bool { return tied[i].Name < tied[j].Name })
	return tied
}

// readStatusRows is how the rows of the agents of an organisation folder are
// read; tests may set it. When nil, the framework's own status is run.
var readStatusRows func(ctx context.Context, deployment string) ([]statusRow, error)

// agentsCheckTimeout bounds that read: a framework status that does not
// answer must not hold a resolve. A read takes about a second; tests may set
// it.
var agentsCheckTimeout = 30 * time.Second

// statusAgents is the agents of the framework's status answer, each with its
// instance rows.
type statusAgents struct {
	Agents *[]struct {
		Instances []statusRow `json:"instances"`
	} `json:"agents"`
}

// statusHeadsMaxAge lets the framework's status take the newest commit of the
// organisation's repositories from what this machine saw in the last day, its
// longest: with no such age it asks each remote, which is most of the read's
// time, for whether an agent's modules are behind. No row that the client reads
// says that. The agents, their threads and their state are read now, always.
const statusHeadsMaxAge = "86400"

// frameworkStatusRows runs the framework's `status --json --dir deployment`
// and gives its instance rows. The answer is the status itself, `{"agents":
// [...], ...}`; a refusal is the framework's envelope, `{"ok": false,
// "error": {...}}`. An envelope whose result is the status is read too.
func frameworkStatusRows(ctx context.Context, deployment string) ([]statusRow, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return nil, err
	}
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, interpreter.Path, proof.Launcher, "status", "--json", "--max-age", statusHeadsMaxAge, "--dir", deployment)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// When the deadline kills it, a process that it started and that still
	// holds its output does not hold the read.
	cmd.WaitDelay = time.Second
	runErr := cmd.Run()
	return statusRowsOf(bytes.TrimSpace(stdout.Bytes()), runErr, strings.TrimSpace(stderr.String()))
}

// statusRowsOf reads the instance rows of a status answer (frameworkStatusRows):
// the command's output, its error, and what it said on stderr.
func statusRowsOf(output []byte, runErr error, said string) ([]statusRow, error) {
	var answer struct {
		OK     *bool                `json:"ok"`
		Error  *spawnFrameworkError `json:"error"`
		Result *statusAgents        `json:"result"`
		statusAgents
	}
	parseErr := json.Unmarshal(output, &answer)
	switch {
	case parseErr == nil && answer.Error != nil:
		return nil, fmt.Errorf("%s: %s", answer.Error.Code, answer.Error.Message)
	case runErr != nil:
		return nil, fmt.Errorf("%v: %s", runErr, said)
	case parseErr != nil:
		return nil, fmt.Errorf("the framework's status is not JSON: %w", parseErr)
	case answer.OK != nil && !*answer.OK:
		return nil, errors.New("the framework's status refused, and said no error")
	}
	agents := answer.Agents
	if answer.Result != nil {
		agents = answer.Result.Agents
	}
	if agents == nil {
		return nil, errors.New("the framework's status names no agents")
	}
	var rows []statusRow
	for _, agent := range *agents {
		rows = append(rows, agent.Instances...)
	}
	return rows, nil
}

// tiedAgentsOf is the agents of this agent's organisation folder that work
// for conversationID now, but this agent itself. An identity with no record
// (no agent's seat) knows no organisation folder: none. A read that fails
// refuses with agents_check_unavailable (exit 75), and nothing is resolved.
func tiedAgentsOf(ctx context.Context, home standinghome.Home, conversationID string) ([]tiedAgent, error) {
	record, err := agentRecordOf(home)
	if err != nil || record == nil || strings.TrimSpace(record.Workspace.Deployment) == "" {
		return nil, err
	}
	rows, err := agentsNow(ctx, record.Workspace.Deployment)
	if err != nil {
		return nil, &refusal{code: codeAgentsCheckUnavailable, exit: exitParentCheckUnavailable,
			message: "the agents that work for this thread could not be read now (" + err.Error() + "), so nothing was resolved; run the command again"}
	}
	return tiedAgentsIn(rows, conversationID, record.Instance), nil
}

// agentsNow is the rows of the agents of the organisation folder deployment,
// as `aweb status` reads them. Its error says on one line why there are none.
func agentsNow(ctx context.Context, deployment string) ([]statusRow, error) {
	read := readStatusRows
	if read == nil {
		read = frameworkStatusRows
	}
	readCtx, cancel := context.WithTimeout(ctx, agentsCheckTimeout)
	defer cancel()
	rows, err := read(readCtx, deployment)
	if err != nil {
		if errors.Is(readCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("the framework's status did not answer within %s", agentsCheckTimeout)
		}
		return nil, errors.New(oneLineError(err))
	}
	return rows, nil
}

// openAgentsRefusal refuses a resolve while agents work for the thread, and
// lists them.
func openAgentsRefusal(agents []tiedAgent) error {
	named := make([]string, 0, len(agents))
	for _, agent := range agents {
		named = append(named, fmt.Sprintf("%s (%s)", agent.Name, agent.LiveState))
	}
	r := refuse(codeOpenAgents, "%d %s still %s for this thread: %s. Resolve it when %s done, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
		len(agents), plural(len(agents), "agent", "agents"), plural(len(agents), "works", "work"), strings.Join(named, ", "), plural(len(agents), "it is", "they are"))
	r.fields = map[string]any{"agents": agents}
	return r
}

// oneLineError is err's text on one line.
func oneLineError(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// formatAgentLine is the agent line of an agent that works for a thread and
// opens none: `agent: <name> | <doing>`, with `task: <slug>` as its second
// line when it names a Task. doing is cut as a starting line's title.
func formatAgentLine(agentName, doing, task string) string {
	line := agentLinePrefix + strings.TrimSpace(agentName) + " | " + normalizeStartingTitle(doing)
	if task = strings.TrimSpace(task); task != "" {
		line += "\n" + taskLinePrefix + task
	}
	return line
}
