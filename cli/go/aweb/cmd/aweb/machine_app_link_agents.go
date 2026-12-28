package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// linkedAgent is one agent in a report to the app's server
// (docs/machine-link.md). These fields are all that leaves the machine; a nil
// one is not known.
type linkedAgent struct {
	Name      string  `json:"name"`
	Agent     string  `json:"agent"`
	Soul      string  `json:"soul"`
	State     *string `json:"state"`
	Model     *string `json:"model"`
	Harness   *string `json:"harness"`
	StartedBy *string `json:"started_by"`
	StartedAt *string `json:"started_at"`
	Thread    *string `json:"thread"`
	// OpensThread says that it opened a thread of its own under Thread, and
	// TopLevelThreads that it may open a thread with the person.
	OpensThread     *bool `json:"opens_thread"`
	TopLevelThreads *bool `json:"top_level_threads"`
}

// linkedRow is an agent as the framework's status lists it, of which the
// report is made.
type linkedRow struct {
	Instance  string          `json:"instance"`
	Home      string          `json:"home"`
	Running   *bool           `json:"running"`
	Activity  *string         `json:"activity"`
	Waiting   json.RawMessage `json:"waitingOnYou"`
	End       string          `json:"sessionEnd"`
	LiveState *string         `json:"liveState"`
	Harness   string          `json:"harness"`
	Model     string          `json:"model"`
	Launch    struct {
		Model string `json:"model"`
	} `json:"launch"`
	SpawnedBy json.RawMessage `json:"spawnedBy"`
	StartedAt string          `json:"startedAt"`
	ForThread *struct {
		ConversationID string `json:"conversationId"`
		OpensThread    *bool  `json:"opensThread"`
	} `json:"forThread"`
	TopLevelThreads *bool `json:"topLevelThreads"`
}

// state is the agent's state in the words of docs/machine-link.md, "" when
// nothing says it. That an agent runs and nothing says whether it works is not
// idle, though the framework's live state then reads so.
func (r linkedRow) state() string {
	live, activity := "", ""
	if r.LiveState != nil {
		live = *r.LiveState
	}
	if r.Activity != nil {
		activity = *r.Activity
	}
	runs := activity != "" || r.Running != nil && *r.Running
	switch {
	case runs && len(r.Waiting) > 0 && string(r.Waiting) != "null":
		return "needs-you"
	case activity == "working" || activity == "idle":
		return activity
	case runs:
		return ""
	case r.End == "lost":
		return "lost"
	case live == "failed" || live == "stopped":
		return live
	}
	return ""
}

var (
	// linkModel is the form of a model's name, as a provider writes it.
	linkModel  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@\[\]-]{0,127}$`)
	linkTime   = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$`)
	linkThread = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// formed is value, or nil when it does not have form: a report holds names and
// no text.
func formed(form *regexp.Regexp, value string) *string {
	if !form.MatchString(value) {
		return nil
	}
	return &value
}

// linkedAgents is the agents to report of what the framework lists. One that
// has no key of its own yet is left out.
func linkedAgents(line []byte) ([]linkedAgent, error) {
	var status struct {
		Agents []struct {
			Name      string      `json:"name"`
			Instances []linkedRow `json:"instances"`
		} `json:"agents"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(line, &status); err != nil {
		return nil, fmt.Errorf("the framework's answer does not read: %w", err)
	}
	if status.Error != nil {
		return nil, fmt.Errorf("the framework answered %s", status.Error.Code)
	}
	agents := []linkedAgent{}
	for _, soul := range status.Agents {
		for _, row := range soul.Instances {
			key := agentKey(row.Home)
			if key == "" || !linkName.MatchString(row.Instance) || !linkName.MatchString(soul.Name) {
				continue
			}
			agent := linkedAgent{Name: row.Instance, Agent: key, Soul: soul.Name,
				Model: formed(linkModel, cmp.Or(row.Launch.Model, row.Model)), Harness: formed(linkName, row.Harness),
				StartedBy: formed(linkName, startedBy(row.SpawnedBy)), StartedAt: formed(linkTime, row.StartedAt),
				TopLevelThreads: row.TopLevelThreads}
			if row.ForThread != nil {
				if agent.Thread = formed(linkThread, row.ForThread.ConversationID); agent.Thread != nil {
					agent.OpensThread = row.ForThread.OpensThread
				}
			}
			if state := row.state(); state != "" {
				agent.State = &state
			}
			agents = append(agents, agent)
		}
	}
	if len(agents) > appLinkMostAgents {
		return nil, fmt.Errorf("one report holds %d agents, and this machine has %d", appLinkMostAgents, len(agents))
	}
	slices.SortFunc(agents, func(a, b linkedAgent) int { return strings.Compare(a.Name, b.Name) })
	return agents, nil
}

// startedBy is the name of the agent that started one, "" for a person.
func startedBy(spawnedBy json.RawMessage) string {
	var agent struct {
		Instance string `json:"instance"`
	}
	_ = json.Unmarshal(spawnedBy, &agent)
	return agent.Instance
}

// agentKey is the public key that the mail of the agent in agentHome shows, ""
// when it has none (yet). The agent can write what it is read from, so what is
// no key is not said.
func agentKey(agentHome string) string {
	if agentHome == "" {
		return ""
	}
	key := ""
	if identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(agentHome, standinghome.SeatDirName, standinghome.IdentityFile)); err == nil {
		key = strings.TrimSpace(identity.DID)
	} else if grant, err := awconfig.LoadGrantHome(filepath.Join(agentHome, permanentGrantDir)); err == nil {
		key = strings.TrimSpace(grant.Subject.DIDKey)
	}
	if _, err := awid.ExtractPublicKey(key); err != nil {
		return ""
	}
	return key
}

// watchLinkedAgents says the agents of the organization in dir, now and at each
// change, until the framework's watch ends, which is always a failure, or ctx does.
func watchLinkedAgents(ctx context.Context, framework frameworkbundle.Framework, dir string, say func([]linkedAgent)) error {
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var stderr tail
	run := exec.CommandContext(ctx, interpreter.Path, proof.Launcher, "status", "--json", "--watch", "--rows")
	run.Dir, run.Env, run.Stderr = dir, os.Environ(), &stderr
	run.WaitDelay = 5 * time.Second
	out, err := run.StdoutPipe()
	if err != nil {
		return err
	}
	if err := run.Start(); err != nil {
		return err
	}
	read := func() error {
		lines := bufio.NewReaderSize(out, 1<<20)
		for {
			line, err := lines.ReadBytes('\n')
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
					return nil
				}
				return err
			}
			agents, err := linkedAgents(line)
			if err != nil {
				return err
			}
			say(agents)
		}
	}
	readErr := read()
	stop()
	waitErr := run.Wait()
	switch {
	case readErr != nil:
		return readErr
	case stderr.last() != "":
		return fmt.Errorf("the framework's watch ended: %s", stderr.last())
	}
	return fmt.Errorf("the framework's watch ended: %w", cmp.Or(waitErr, io.EOF))
}

// tail keeps the end of what is written to it.
type tail struct{ data []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	t.data = t.data[max(0, len(t.data)-4096):]
	return len(p), nil
}

// last is the last line that is not empty.
func (t *tail) last() string {
	lines := bytes.Split(bytes.TrimSpace(t.data), []byte("\n"))
	return strings.TrimSpace(string(lines[len(lines)-1]))
}
