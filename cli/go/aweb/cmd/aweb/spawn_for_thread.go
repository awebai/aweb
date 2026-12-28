package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"unicode/utf8"
)

const startingLinePrefix = "starting: "
const maxStartingTitleRunes = 60

// codeThreadLineNotSent is the code of the spawn's warning that its agent or
// starting line did not go into the thread (threadLineWarning). It refuses
// nothing: the agent is spawned, its tie is recorded, and the spawn exits 0.
const codeThreadLineNotSent = "thread_line_not_sent"

// spawnValueFlags, spawnSwitchFlags, and spawnArityFlags mirror the `spawn` row
// of framework/lib/command-flags.mjs and are pinned against it by
// TestSpawnForThreadFlagsMatchFrameworkCommandFlags.
var spawnValueFlags = map[string]bool{
	"--agents-root": true, "--backend": true, "--base": true, "--branch": true,
	"--dir": true, "--doing": true, "--expect-decision": true, "--for-task": true,
	"--for-thread": true, "--harness": true, "--herdr-socket": true,
	"--idempotency-key": true, "--instance": true, "--launch-choice": true,
	"--answers-to": true, "--launch-config": true, "--made-by-automation": true, "--max-age": true,
	"--model": true, "--name": true, "--owner-act": true, "--parent": true, "--permanent": true, "--provider": true,
	"--purpose": true, "--relation": true, "--relative-root": true,
	"--relative-to": true, "--repo": true, "--runtime": true, "--server": true,
	"--task": true, "--task-file": true, "--team": true, "--thread-title": true,
	"--trigger-event": true, "--wake-cron": true, "--wake-every": true,
	"--wake-file": true, "--wake-json": true, "--wake-message": true, "--wake-message-file": true,
	"--wake-tz": true, "--work": true, "--work-dir": true,
}

var spawnSwitchFlags = map[string]bool{
	"--allow-child-spawns": true, "--background": true, "--json": true,
	"--no-background": true, "--no-child-spawns": true, "--no-launch": true,
	"--no-yolo": true, "--preview": true, "--related-work": true,
	"--same-work": true, "--suggest-name": true, "--yolo": true,
}

var spawnArityFlags = map[string]int{
	"--provider": 2,
}

// sendStartingLine sends the spawn's quiet line into the thread: the
// `starting: ` line, or the `agent: ` line (forThreadParsed.threadLine).
// When nil, defaultSendStartingLine is used; tests may set this hook.
var sendStartingLine func(ctx context.Context, conversationID, body string) error

// defaultSendStartingLine sends body with `mail send` in this process. Its
// context carries body (withSpawnThreadLine), so the hand check lets this one
// line through (checkHandLine): the same line from an agent's own mail send is
// refused (agent_line_by_hand, starting_line_by_hand).
func defaultSendStartingLine(_ context.Context, conversationID, body string) error {
	var out, errOut bytes.Buffer
	code := runCLIContext(withSpawnThreadLine(context.Background(), body), []string{"mail", "send", "--conversation-id", conversationID, "--body", body}, &out, &errOut)
	if code != 0 {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if msg == "" {
			msg = fmt.Sprintf("mail send ended with exit %d and gave no reason", code)
		}
		return errors.New(msg)
	}
	return nil
}

type forThreadParsed struct {
	present        bool
	conversationID string
	// title is --thread-title: the agent opens its own thread under the
	// thread. doing is --doing: the agent works for the thread and opens
	// none. Exactly one of title and doing is set. task is --for-task: with
	// doing it goes in the agent line; with title, into the agent's task, so
	// that the thread it opens gets it (forThreadTaskBlock).
	title         string
	doing         string
	task          string
	preview       bool
	jsonOutput    bool
	soul          string
	purpose       string
	name          string
	taskText      string
	hasTaskText   bool
	taskFile      string
	forwardedArgs []string
}

// parseForThreadArgs scans spawn args for --for-thread <conversation_id> and
// --thread-title <title>. When neither is present, present is false and the
// caller takes the untouched syscall.Exec handoff path.
func parseForThreadArgs(args []string, globalJSON bool) (forThreadParsed, error) {
	var p forThreadParsed
	p.jsonOutput = globalJSON

	given := map[string]bool{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, _, _ := strings.Cut(a, "=")
		switch name {
		case "--for-thread", "--thread-title", "--doing", "--for-task":
			given[name] = true
		}
	}
	if len(given) == 0 {
		return p, nil
	}
	for _, flag := range []string{"--thread-title", "--doing", "--for-task"} {
		if given[flag] && !given["--for-thread"] {
			return p, usage("%s requires --for-thread <conversation_id>", flag)
		}
	}
	if given["--thread-title"] && given["--doing"] {
		return p, usage("--for-thread takes one of --thread-title (the agent opens its own thread under it) and --doing (it works for the thread and opens none), not both")
	}
	p.present = true
	hasDoing := given["--doing"]

	positionals := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--for-thread" {
			if i+1 >= len(args) {
				return p, usage("--for-thread requires a conversation UUID")
			}
			i++
			p.conversationID = strings.TrimSpace(args[i])
			continue
		}
		if val, ok := strings.CutPrefix(a, "--for-thread="); ok {
			p.conversationID = strings.TrimSpace(val)
			continue
		}
		if a == "--thread-title" {
			if i+1 >= len(args) {
				return p, usage("--thread-title requires a thread title")
			}
			i++
			p.title = args[i]
			continue
		}
		if val, ok := strings.CutPrefix(a, "--thread-title="); ok {
			p.title = val
			continue
		}
		if a == "--doing" || a == "--for-task" {
			if i+1 >= len(args) {
				return p, usage("%s requires a value", a)
			}
			i++
			if a == "--doing" {
				p.doing = args[i]
			} else {
				p.task = args[i]
			}
			continue
		}
		if val, ok := strings.CutPrefix(a, "--doing="); ok {
			p.doing = val
			continue
		}
		if val, ok := strings.CutPrefix(a, "--for-task="); ok {
			p.task = val
			continue
		}
		if a == "--preview" {
			p.preview = true
			p.forwardedArgs = append(p.forwardedArgs, a)
			continue
		}
		if a == "--json" || a == "--json=true" {
			p.jsonOutput = true
			p.forwardedArgs = append(p.forwardedArgs, a)
			continue
		}
		if arity, ok := spawnArityFlags[a]; ok {
			p.forwardedArgs = append(p.forwardedArgs, a)
			for k := 0; k < arity; k++ {
				if i+1 >= len(args) {
					return p, usage("%s requires %d arguments", a, arity)
				}
				i++
				p.forwardedArgs = append(p.forwardedArgs, args[i])
			}
			continue
		}
		if a == "--task" {
			if i+1 >= len(args) {
				return p, usage("--task requires a value")
			}
			i++
			p.taskText = args[i]
			p.hasTaskText = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--task="); ok {
			p.taskText = val
			p.hasTaskText = true
			continue
		}
		if a == "--task-file" {
			if i+1 >= len(args) {
				return p, usage("--task-file requires a path")
			}
			i++
			p.taskFile = args[i]
			continue
		}
		if val, ok := strings.CutPrefix(a, "--task-file="); ok {
			p.taskFile = val
			continue
		}
		if a == "--purpose" && i+1 < len(args) {
			p.purpose = args[i+1]
			p.forwardedArgs = append(p.forwardedArgs, a, args[i+1])
			i++
			continue
		}
		if val, ok := strings.CutPrefix(a, "--purpose="); ok {
			p.purpose = val
			p.forwardedArgs = append(p.forwardedArgs, a)
			continue
		}
		if a == "--name" && i+1 < len(args) {
			p.name = args[i+1]
			p.forwardedArgs = append(p.forwardedArgs, a, args[i+1])
			i++
			continue
		}
		if val, ok := strings.CutPrefix(a, "--name="); ok {
			p.name = val
			p.forwardedArgs = append(p.forwardedArgs, a)
			continue
		}
		if strings.HasPrefix(a, "-") {
			flagName, _, hasEq := strings.Cut(a, "=")
			if spawnValueFlags[flagName] {
				if hasEq {
					p.forwardedArgs = append(p.forwardedArgs, a)
				} else {
					if i+1 >= len(args) {
						return p, usage("%s requires a value", flagName)
					}
					p.forwardedArgs = append(p.forwardedArgs, a, args[i+1])
					i++
				}
				continue
			}
			if spawnSwitchFlags[flagName] {
				p.forwardedArgs = append(p.forwardedArgs, a)
				continue
			}
			return p, usage("aweb spawn --for-thread: unknown flag %s", flagName)
		}
		positionals++
		if positionals == 1 {
			p.soul = a
			p.forwardedArgs = append(p.forwardedArgs, a)
			continue
		}
		if positionals == 2 {
			p.taskText = a
			p.hasTaskText = true
			continue
		}
		p.forwardedArgs = append(p.forwardedArgs, a)
	}

	if !conversationUUID.MatchString(p.conversationID) {
		return p, usage("--for-thread must be a lowercase conversation UUID, got %q", p.conversationID)
	}
	if hasDoing {
		p.doing = normalizeStartingTitle(p.doing)
		if p.doing == "" {
			return p, usage("--doing requires what the agent does for the thread")
		}
	} else {
		p.title = normalizeStartingTitle(p.title)
		if p.title == "" {
			return p, usage("--for-thread requires --thread-title <title> or --doing <what it does>")
		}
	}
	p.task = strings.TrimSpace(p.task)
	if given["--for-task"] && (p.task == "none" || !taskSlug.MatchString(p.task)) {
		return p, usage("--for-task must be a Task's slug (lowercase letters, digits and dashes, at most 64), got %q", p.task)
	}
	if p.hasTaskText && p.taskFile != "" {
		return p, usage("choose one of --task or --task-file, not both")
	}
	return p, nil
}

// normalizeStartingTitle trims, collapses whitespace to single spaces, and cuts
// the title at 60 Unicode code points per the `starting: ` wire rule.
func normalizeStartingTitle(rawTitle string) string {
	title := strings.Join(strings.Fields(strings.TrimSpace(rawTitle)), " ")
	if utf8.RuneCountInString(title) > maxStartingTitleRunes {
		runes := []rune(title)
		title = strings.TrimSpace(string(runes[:maxStartingTitleRunes]))
	}
	return title
}

// posixShellQuote wraps s in POSIX single quotes; each single quote in s
// closes the quote, adds a backslash-escaped quote and opens it again, so $,
// backticks, and backslashes are never expanded by a shell.
func posixShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// forThreadTaskBlock builds the header block prepended to the spawned agent's
// task when --for-thread <conversation_id> is given, carrying both the parent
// conversation ID and the exact thread title used in the `starting: ` line,
// and with --for-task the Task that the thread it opens is for (task, ""
// without it): the command that opens the thread sends its task line.
func forThreadTaskBlock(conversationID, title, task string) string {
	if task == "" {
		return fmt.Sprintf(
			"## Parent thread\n"+
				"You work for thread `%s`.\n"+
				"When you open a thread with the person, use the title %q and make it a child of that thread:\n"+
				"  aweb mail send --to <person> --subject %s --parent %s --body-file <file>\n"+
				"Do not open a thread with the person without `--parent %s`.",
			conversationID, title, posixShellQuote(title), conversationID, conversationID,
		)
	}
	return fmt.Sprintf(
		"## Parent thread\n"+
			"You work for thread `%s`, on the Task `%s`.\n"+
			"When you open a thread with the person, use the title %q, make it a child of that thread, and give it that Task:\n"+
			"  aweb mail send --to <person> --subject %s --parent %s --task %s --body-file <file>\n"+
			"Do not open a thread with the person without `--parent %s --task %s`.",
		conversationID, task, title, posixShellQuote(title), conversationID, task, conversationID, task,
	)
}

// formatStartingLine formats the wire body for the `starting: ` quiet line:
// `starting: <agentName> | <title>` with title trimmed, single-line, and cut
// at 60 Unicode code points.
func formatStartingLine(agentName, rawTitle string) string {
	name := strings.TrimSpace(agentName)
	title := normalizeStartingTitle(rawTitle)
	if title == "" {
		title = name
	}
	return startingLinePrefix + name + " | " + title
}

type spawnFrameworkEnvelope struct {
	OK     bool                 `json:"ok"`
	Result json.RawMessage      `json:"result"`
	Error  *spawnFrameworkError `json:"error"`
}

type spawnFrameworkError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type spawnJSONResult struct {
	Instance string `json:"instance"`
	Agent    string `json:"agent"`
	Home     string `json:"home"`
	// Launched is true for an agent that runs, and false for one that the
	// spawn made and did not start (--no-launch). Any other value, or none,
	// does not say.
	Launched any `json:"launched"`
}

// spawnWarning is what a spawn that succeeded could not do: `spawn --json`
// has it as `warning`, only when there is one.
type spawnWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// threadLineWarning says, in one line, that the spawn's line (kind: "agent
// line" or "starting line") was not sent into the thread, and why; and that
// the agent and its tie, which the framework recorded, are there all the
// same. why is the client's words for any refusal or failure of the send;
// after a timeout, they say that the line may have arrived.
func threadLineWarning(spawned spawnJSONResult, conversationID, kind, why string) *spawnWarning {
	name, state := strings.TrimSpace(spawned.Instance), "is spawned"
	if name == "" {
		name = "the agent"
	}
	switch spawned.Launched {
	case true:
		state = "runs"
	case false:
		state = "is spawned and not started"
	}
	return &spawnWarning{Code: codeThreadLineNotSent, Message: fmt.Sprintf("%s %s, and its tie to thread %s holds, but its %s was not sent there: %s",
		name, state, conversationID, kind, strings.Join(strings.Fields(why), " "))}
}

// tieArgs are the framework's flags of the tie, which it records in the
// agent's own record (instance.json `forThread`). A title tie's --for-task is
// in the agent's task (taskArgs), not in the record: the record and its
// contract keep a title tie's task null.
func (p forThreadParsed) tieArgs() []string {
	args := []string{"--for-thread", p.conversationID}
	if p.doing == "" {
		return append(args, "--thread-title", p.title)
	}
	args = append(args, "--doing", p.doing)
	if p.task != "" {
		args = append(args, "--for-task", p.task)
	}
	return args
}

// threadLine is the quiet line that the spawn sends into the thread for
// instance: the starting line of an agent that opens its own thread under it
// (--thread-title), or the agent line of one that works for it and opens
// none (--doing).
func (p forThreadParsed) threadLine(instance string) string {
	if p.doing != "" {
		return formatAgentLine(instance, p.doing, p.task)
	}
	return formatStartingLine(instance, p.title)
}

// taskArgs are the framework's flags of the agent's task. An agent that
// opens its own thread gets the parent thread's block first
// (forThreadTaskBlock), in a private file; one that opens none gets its task
// as it was given.
func (p forThreadParsed) taskArgs() (args []string, cleanup func(), err error) {
	cleanup = func() {}
	if p.doing != "" {
		switch {
		case p.taskFile != "":
			return []string{"--task-file", p.taskFile}, cleanup, nil
		case p.hasTaskText:
			return []string{"--task", p.taskText}, cleanup, nil
		}
		return nil, cleanup, nil
	}
	originalTask := p.taskText
	if p.taskFile != "" {
		data, err := os.ReadFile(p.taskFile)
		if err != nil {
			return nil, cleanup, fmt.Errorf("read --task-file %s: %w", p.taskFile, err)
		}
		originalTask = string(data)
	}
	block := forThreadTaskBlock(p.conversationID, p.title, p.task)
	combinedTask := block + "\n"
	if strings.TrimSpace(originalTask) != "" {
		combinedTask = block + "\n\n" + originalTask
	}
	tmpFile, err := os.CreateTemp("", "aweb-spawn-for-thread-*.md")
	if err != nil {
		return nil, cleanup, fmt.Errorf("create task file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup = func() { os.Remove(tmpPath) }
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		tmpFile.Close()
		return nil, cleanup, fmt.Errorf("chmod task file: %w", err)
	}
	if _, err := tmpFile.WriteString(combinedTask); err != nil {
		tmpFile.Close()
		return nil, cleanup, fmt.Errorf("write task file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, cleanup, fmt.Errorf("close task file: %w", err)
	}
	return []string{"--task-file", tmpPath}, cleanup, nil
}

func runSpawnForThread(ctx context.Context, out, errOut io.Writer, p forThreadParsed) error {
	if ctx == nil {
		ctx = context.Background()
	}
	readCard := readSpawnCard
	if readCard == nil {
		readCard = defaultReadSpawnCard
	}
	if err := checkSpawnForThread(readCard(ctx, p.conversationID), p); err != nil {
		return err
	}
	framework, err := foregroundFramework()
	if err != nil {
		return refuse(codeFrameworkRefused, "%v", err)
	}
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return refuse(codeFrameworkRefused, "%v", err)
	}

	taskArgs, cleanup, err := p.taskArgs()
	defer cleanup()
	if err != nil {
		return err
	}

	fwArgs := append([]string{"spawn"}, p.forwardedArgs...)
	fwArgs = append(fwArgs, p.tieArgs()...)
	fwArgs = append(fwArgs, taskArgs...)
	hasJSON := false
	for _, a := range fwArgs {
		if a == "--json" || a == "--json=true" {
			hasJSON = true
			break
		}
	}
	if !hasJSON {
		fwArgs = append(fwArgs, "--json")
	}

	cmd := exec.CommandContext(ctx, interpreter.Path, append([]string{proof.Launcher}, fwArgs...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	trimmed := bytes.TrimSpace(stdout.Bytes())
	var env spawnFrameworkEnvelope
	parsedOK := len(trimmed) > 0 && json.Unmarshal(trimmed, &env) == nil

	if runErr != nil || !parsedOK || !env.OK {
		if parsedOK && env.Error != nil {
			return refuse(env.Error.Code, "%s", env.Error.Message)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		return fmt.Errorf("spawn failed: %s", msg)
	}

	var spawned spawnJSONResult
	_ = json.Unmarshal(env.Result, &spawned)
	instanceName := strings.TrimSpace(spawned.Instance)

	if p.preview {
		line := ""
		if instanceName != "" {
			line = p.threadLine(instanceName)
		}
		if p.jsonOutput {
			answer := map[string]any{"preview": env.Result, "for_thread": p.conversationID, "sent": false}
			if p.doing != "" {
				answer["doing"], answer["task"], answer["agent_line"] = p.doing, nullable(p.task), line
			} else {
				answer["title"], answer["task_block"], answer["starting_line"] = p.title, forThreadTaskBlock(p.conversationID, p.title, p.task), line
			}
			return json.NewEncoder(out).Encode(answer)
		}
		fmt.Fprintf(out, "preview %s → %s (for thread %s; nothing was created)\n", spawned.Agent, instanceName, p.conversationID)
		if p.doing == "" {
			fmt.Fprintf(out, "\n%s\n\n", forThreadTaskBlock(p.conversationID, p.title, p.task))
		}
		if line != "" {
			fmt.Fprintf(out, "would send to thread %s: %s\n", p.conversationID, line)
		}
		return nil
	}
	return p.report(ctx, out, errOut, env.Result)
}

// report sends the line of the agent that the framework spawned into the
// thread, and says what was done. result is the framework's answer. The agent
// is there whatever the send gives: a line that did not go is a warning
// (threadLineWarning), and is not sent again.
func (p forThreadParsed) report(ctx context.Context, out, errOut io.Writer, result json.RawMessage) error {
	var spawned spawnJSONResult
	_ = json.Unmarshal(result, &spawned)
	instanceName := strings.TrimSpace(spawned.Instance)
	kind := "starting line"
	if p.doing != "" {
		kind = "agent line"
	}

	line := ""
	var warning *spawnWarning
	if instanceName == "" {
		warning = threadLineWarning(spawned, p.conversationID, kind, "the spawn's answer does not name the agent")
	} else {
		line = p.threadLine(instanceName)
		sender := sendStartingLine
		if sender == nil {
			sender = defaultSendStartingLine
		}
		if sendErr := sender(ctx, p.conversationID, line); sendErr != nil {
			warning = threadLineWarning(spawned, p.conversationID, kind, sendErr.Error())
		}
	}
	sent := warning == nil
	if warning != nil {
		fmt.Fprintf(errOut, "warning: %s: %s\n", warning.Code, warning.Message)
	}

	if p.jsonOutput {
		answer := map[string]any{"spawn": result, "for_thread": p.conversationID}
		if p.doing != "" {
			answer["doing"], answer["task"], answer["agent_line"], answer["agent_sent"] = p.doing, nullable(p.task), line, sent
		} else {
			answer["title"], answer["starting_line"], answer["starting_sent"] = p.title, line, sent
		}
		if warning != nil {
			answer["warning"] = warning
		}
		return json.NewEncoder(out).Encode(answer)
	}
	fmt.Fprintf(out, "spawned %s (%s)\n", instanceName, spawned.Home)
	if sent {
		fmt.Fprintf(out, "sent to thread %s: %s\n", p.conversationID, line)
	}
	return nil
}

// nullable is s, or nil for "": a JSON null.
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
