package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// An agent's mail whose first line is a line that a command writes is
// refused with the command to use; only the first line counts, the other
// lines are not this check's, and the bridge's own state lines go (its mark
// lets no task, parent, agent or starting line through).
func TestHandLineRefusal(t *testing.T) {
	const thread = "1a1a1a1a-2222-4333-8444-555555555555"
	refused := []struct{ body, code, way string }{
		{"task: task-d13-28", codeTaskLineByHand, "--conversation-id " + thread + " --task <slug|none>"},
		{"task: none", codeTaskLineByHand, "--task"},
		{"task: Not A Slug", codeTaskLineByHand, "--task"},
		{"  \n\ttask: task-d13-28\nmore", codeTaskLineByHand, "--task"},
		{"task: x\r\n", codeTaskLineByHand, "--task"},
		{"parent: " + thread, codeParentLineByHand, "--parent"},
		{"parent: none", codeParentLineByHand, "--conversation-id " + thread + " --parent <conversation_id|none>"},
		{"\nparent: junk", codeParentLineByHand, "--parent"},
		{"state: working", codeWorkingLineByHand, "aweb mail state working --conversation-id " + thread},
		{"state: working on the fix", codeWorkingLineByHand, "aweb mail state working"},
		{"  state: working\r\n", codeWorkingLineByHand, "aweb mail state working"},
		{"state: read", codeReadLineByHand, "the stream bridge sends"},
		{"state: read\nmore", codeReadLineByHand, "the stream bridge sends"},
		{"agent: weasley-fix | The fix of the count", codeAgentLineByHand, `aweb spawn --for-thread <conversation_id> --doing "<what it does>"`},
		{"agent: weasley-fix | The fix of the count\ntask: task-d13-28", codeAgentLineByHand, "a thread's own agent is never an agent line of it"},
		{"  \n\tagent: weasley-fix | The fix", codeAgentLineByHand, "--doing"},
		{"\r\nagent: weasley-fix | The fix\r\n", codeAgentLineByHand, "--doing"},
		{"starting: luna-threads | Threads in aweb", codeStartingLineByHand, `aweb spawn --for-thread <conversation_id> --thread-title "<title>"`},
		{"starting: luna-threads | Threads in aweb\ntask: task-d13-28", codeStartingLineByHand, "--thread-title"},
		{" \t\nstarting: luna-threads | Threads", codeStartingLineByHand, "--thread-title"},
		{"\r\n starting: luna-threads | Threads\r\n", codeStartingLineByHand, "--thread-title"},
	}
	for _, tc := range refused {
		err := handLineRefusal(tc.body, thread, false)
		if err == nil || err.code != tc.code || err.exit != 2 {
			t.Errorf("%q: %v; want %s, exit 2", tc.body, err, tc.code)
			continue
		}
		if !strings.Contains(err.message, tc.way) || !strings.HasSuffix(err.message, "nothing was sent") {
			t.Errorf("%q: the refusal names no way: %s", tc.body, err.message)
		}
		if strings.Contains(err.message, streamBridgeEnv) {
			t.Errorf("%q: the refusal names the bridge's mark: %s", tc.body, err.message)
		}
	}
	// The words of the two refusals, whole.
	if err := handLineRefusal("agent: a | b", thread, false); err == nil || err.message != `this mail is an agent line (agent: ), which only aweb spawn --for-thread <conversation_id> --doing "<what it does>" sends, when it starts the agent; a thread's own agent is never an agent line of it; nothing was sent` {
		t.Errorf("the agent line's refusal: %v", err)
	}
	if err := handLineRefusal("starting: a | b", thread, false); err == nil || err.message != `this mail is a starting line (starting: ), which only aweb spawn --for-thread <conversation_id> --thread-title "<title>" sends, when it starts the agent; nothing was sent` {
		t.Errorf("the starting line's refusal: %v", err)
	}
	// A new thread has no ID yet: the way says where it goes.
	if err := handLineRefusal("task: x", unknownConversation, false); err == nil || !strings.Contains(err.message, "--conversation-id <conversation_id> --task") {
		t.Errorf("a new thread's task line: %v", err)
	}
	passes := []string{
		"thinking: I look at the branch", "points: Two to go\n<items boxes><item>One</item></items>",
		"title: Threads in aweb", "moved: " + thread, "dropped: " + thread,
		"state: waiting for the review\non: task:fix-the-count", "state: idle", "state: workingly", "state:working",
		"Task: the fix", "The task: the fix", "tasks: two", "Parent: the thread", "State: working", "State: read",
		"My answer.\ntask: x", "My answer.\nstate: working", "",
		"My answer.\nagent: weasley-fix | The fix", "The fix is in.\nstarting: luna-threads | Threads",
		"Agent: weasley-fix | The fix", "agents: two", "agent:weasley-fix", "The agent: weasley-fix",
		"Starting: luna-threads | Threads", "starting:luna-threads", "Starting tomorrow: the fix",
	}
	for _, body := range passes {
		if err := handLineRefusal(body, thread, false); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
	// The bridge sends its own working and read lines; it writes no task or
	// parent line.
	for _, body := range []string{"state: working", "state: read"} {
		if err := handLineRefusal(body, thread, true); err != nil {
			t.Errorf("the bridge's %q: %v", body, err)
		}
	}
	for _, body := range []string{"task: x", "parent: none", "agent: weasley-fix | The fix", "starting: luna-threads | Threads"} {
		if err := handLineRefusal(body, thread, true); err == nil {
			t.Errorf("the bridge's mark let %q through", body)
		}
	}
}

// The decision reads who only for a body that it would refuse: a mail of the
// agent's own person is a message, and a read that fails refuses.
func TestHandLineCheck(t *testing.T) {
	const thread = "1a1a1a1a-2222-4333-8444-555555555555"
	person := "did:aw:person"
	calls := 0
	who := func(err error) func() (whoAnswer, error) {
		return func() (whoAnswer, error) {
			calls++
			return whoAnswer{IDChainResult: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNearestHuman), HumanID: &person}}, err
		}
	}
	if err := handLineCheck("The fix is in review.", thread, "did:aw:agent", false, who(nil)); err != nil || calls != 0 {
		t.Fatalf("a message: %v, who read %d times", err, calls)
	}
	var r *refusal
	if err := handLineCheck("task: x", thread, "did:aw:agent", false, who(nil)); !errors.As(err, &r) || r.code != codeTaskLineByHand || calls != 1 {
		t.Fatalf("an agent's task line: %v, who read %d times", err, calls)
	}
	if err := handLineCheck("task: x", thread, person, false, who(nil)); err != nil {
		t.Fatalf("the person's own mail: %v", err)
	}
	// A read of who that fails, and an answer that cannot tell now, refuse with
	// the line's own code, exit and message, and say first why the check of the
	// person could not be made.
	unavailable := func() (whoAnswer, error) {
		return whoAnswer{IDChainResult: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeUnavailable), Reason: "evidence_unavailable"}}, nil
	}
	plain := handLineRefusal("state: read", thread, false)
	for why, who := range map[string]func() (whoAnswer, error){
		"the registry did not answer":      who(errors.New("the registry did not answer")),
		"unavailable evidence_unavailable": unavailable,
	} {
		want := "could not establish whether you are your own person: " + why + "; " + plain.message
		if err := handLineCheck("state: read", thread, person, false, who); !errors.As(err, &r) || r.code != codeReadLineByHand || r.exit != plain.exit || r.message != want {
			t.Fatalf("a check that could not be made: %+v; want %q", err, want)
		}
	}
	// A definite answer adds nothing.
	if err := handLineCheck("state: read", thread, "did:aw:agent", false, who(nil)); !errors.As(err, &r) || r.message != plain.message {
		t.Fatalf("an agent's read line: %v; want %q", err, plain.message)
	}
	if err := handLineCheck("state: read", thread, "did:aw:agent", true, who(nil)); err != nil {
		t.Fatalf("the bridge's read line: %v", err)
	}
	// An agent's agent or starting line is refused, also with the bridge's
	// mark; the person's own is a message.
	for _, body := range []string{"agent: weasley-fix | The fix", "starting: luna-threads | Threads"} {
		if err := handLineCheck(body, thread, "did:aw:agent", true, who(nil)); !errors.As(err, &r) || (r.code != codeAgentLineByHand && r.code != codeStartingLineByHand) {
			t.Fatalf("an agent's %q: %v", body, err)
		}
		if err := handLineCheck(body, thread, person, false, who(nil)); err != nil {
			t.Fatalf("the person's own %q: %v", body, err)
		}
	}
}

// Spawn's own send carries its line in its context: the hand check lets that
// one line through, word for word, and only an agent or a starting line. No
// other body, and no context without it, gets through.
func TestSpawnThreadLine(t *testing.T) {
	agentLine := formatAgentLine("weasley-fix", "The fix of the count", "task-d13-28")
	startingLine := formatStartingLine("luna-threads", "Threads in aweb")
	for _, line := range []string{agentLine, startingLine} {
		ctx := withSpawnThreadLine(context.Background(), line)
		if !spawnThreadLine(ctx, line) {
			t.Errorf("spawn's own %q is refused", line)
		}
		// A permit is checked before the messaging client is read.
		if err := checkHandLine(ctx, messaging{}, line, unknownConversation); err != nil {
			t.Errorf("spawn's own %q: %v", line, err)
		}
		for _, other := range []string{line + " again", " " + line, "agent: someone-else | The fix", "starting: someone-else | Threads", "task: task-d13-28", "state: read"} {
			if spawnThreadLine(ctx, other) {
				t.Errorf("the permit of %q lets %q through", line, other)
			}
		}
		if spawnThreadLine(context.Background(), line) {
			t.Errorf("%q goes with no permit", line)
		}
	}
	// A permit for a line that is not spawn's lets nothing through.
	for _, line := range []string{"task: task-d13-28", "parent: none", "state: working", "state: read", "Hello."} {
		if spawnThreadLine(withSpawnThreadLine(context.Background(), line), line) {
			t.Errorf("a permit lets %q through", line)
		}
	}
	if spawnThreadLine(withSpawnThreadLine(context.Background(), ""), "") {
		t.Error("an empty permit lets an empty body through")
	}
}

// The bridge's mark has one name on both sides (stream-bridge.mjs sets it,
// mail_hand_lines.go reads it).
func TestBridgeSendEnvMatchesTheBridge(t *testing.T) {
	path, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "..", "framework", "oats-package", "capabilities", "aweb-messaging", "lib", "stream-bridge.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := `export const BRIDGE_SEND_ENV = "` + streamBridgeEnv + `";`; !strings.Contains(string(data), want) {
		t.Fatalf("stream-bridge.mjs has no %s", want)
	}
}

func TestTaskFlag(t *testing.T) {
	for raw, want := range map[string]string{"task-d13-28": "task-d13-28", " none ": "none", "a": "a", strings.Repeat("a", 64): strings.Repeat("a", 64)} {
		if got, err := taskFlag(raw); err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", " ", "-task", "Task", "task_1", "task d13", strings.Repeat("a", 65), "None", "task\nx"} {
		var r *refusal
		if _, err := taskFlag(raw); !errors.As(err, &r) || r.code != codeTaskInvalid || r.exit != 2 || !strings.Contains(r.message, "nothing was sent") {
			t.Errorf("%q: %v; want %s, exit 2", raw, err, codeTaskInvalid)
		}
	}
}

// The task line's ID is the parent line's rule with the name "task":
// Python's str(uuid.uuid5(uuid.UUID(message_id), "task")).
func TestTaskLineMessageID(t *testing.T) {
	if got := taskLineMessageID("6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"); got != "769b40c7-c110-5915-9921-c38157fd21c3" {
		t.Fatalf("taskLineMessageID = %s", got)
	}
	if taskLineMessageID("not-a-uuid") != "" {
		t.Fatal("an ID that is no UUID derives one")
	}
}

// sendMailWithLines' orders, IDs and answers: the parent line, then the task
// line; a parent opens a new thread; with no body the last line is the mail.
func TestSendMailWithLines(t *testing.T) {
	const (
		child  = "22222222-3333-4444-8555-666666666666"
		parent = "11111111-2222-4333-8444-555555555555"
		chosen = "6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"
	)
	type sent struct {
		body, conversation, subject, to, id string
		opens                               bool
		act                                 bool
	}
	record := func(log *[]sent) mailRequestSender {
		return func(r *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
			*log = append(*log, sent{body: r.Body, conversation: r.ConversationID, subject: r.Subject, to: r.ToStableID, id: r.MessageID, opens: r.NewConversation, act: r.ThreadAct != nil})
			return &awid.SendMessageResponse{ConversationID: child, MessageID: "m" + string(rune('0'+len(*log)))}, nil
		}
	}
	newThread := func() *awid.SendMessageRequest {
		return &awid.SendMessageRequest{Subject: "Fix the count", Body: "Hello", ToStableID: "did:aw:person", NewConversation: true, ConversationID: child, ThreadAct: &awid.ThreadAct{Act: awid.ThreadAsk}}
	}
	inThread := func() *awid.SendMessageRequest {
		return &awid.SendMessageRequest{Body: "Hello", ConversationID: child, ToStableID: "did:aw:person"}
	}
	for _, tc := range []struct {
		name         string
		req          *awid.SendMessageRequest
		parent, task string
		bodyless     bool
		want         []string
		lines        []string
		answer       string
	}{
		{"new thread, parent and task", newThread(), parent, "task-d13-28", false, []string{"parent: " + parent, "task: task-d13-28", "Hello"}, []string{"parent", "task"}, "m3"},
		{"new thread, task alone", newThread(), "", "task-d13-28", false, []string{"Hello", "task: task-d13-28"}, []string{"task"}, "m1"},
		{"new thread, parent none and task", newThread(), "none", "none", false, []string{"Hello", "parent: none", "task: none"}, []string{"parent", "task"}, "m1"},
		{"new thread, parent alone (as before)", newThread(), parent, "", false, []string{"parent: " + parent, "Hello"}, []string{"parent"}, "m2"},
		{"thread, task and body", inThread(), "", "task-d13-28", false, []string{"task: task-d13-28", "Hello"}, []string{"task"}, "m2"},
		{"thread, parent, task and body", inThread(), parent, "task-d13-28", false, []string{"parent: " + parent, "task: task-d13-28", "Hello"}, []string{"parent", "task"}, "m3"},
		{"thread, parent and body (as before)", inThread(), parent, "", false, []string{"Hello", "parent: " + parent}, []string{"parent"}, "m1"},
		{"thread, task alone", inThread(), "", "task-d13-28", true, []string{"task: task-d13-28"}, []string{"task"}, "m1"},
		{"thread, parent and task alone", inThread(), parent, "task-d13-28", true, []string{"parent: " + parent, "task: task-d13-28"}, []string{"parent", "task"}, "m2"},
		{"thread, parent alone (as before)", &awid.SendMessageRequest{Body: "parent: " + parent, ConversationID: child, ToStableID: "did:aw:person"}, parent, "", true, []string{"parent: " + parent}, []string{"parent"}, "m1"},
		{"no line", inThread(), "", "", false, []string{"Hello"}, nil, "m1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log []sent
			resp, lines, err := sendMailWithLines(keyless(), record(&log), tc.req, tc.parent, tc.task, tc.bodyless, sendAgain{})
			if err != nil {
				t.Fatal(err)
			}
			bodies := make([]string, len(log))
			for i, s := range log {
				bodies[i] = s.body
				// Only the first mail of a new thread opens it, with its title
				// and recipient; the rest continue it. Only the question is
				// the act.
				if s.opens != (i == 0 && tc.req.Subject != "") || s.conversation != child {
					t.Errorf("mail %d %q: opens=%v conversation=%s", i, s.body, s.opens, s.conversation)
				}
				// After a new thread's opening the rest continue it with no
				// recipient; in a thread that exists each is addressed as
				// the mail is.
				if tc.req.Subject != "" && i > 0 && (s.to != "" || s.subject != "Re: Fix the count") {
					t.Errorf("mail %d %q continues with to=%q subject=%q", i, s.body, s.to, s.subject)
				}
				if tc.req.Subject == "" && s.to != tc.req.ToStableID {
					t.Errorf("mail %d %q in the thread is to %q; want %q", i, s.body, s.to, tc.req.ToStableID)
				}
				if s.act != (s.body == "Hello" && tc.req.ThreadAct != nil) {
					t.Errorf("mail %d %q: act=%v", i, s.body, s.act)
				}
			}
			if strings.Join(bodies, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("sent %q; want %q", bodies, tc.want)
			}
			if strings.Join(lines, ",") != strings.Join(tc.lines, ",") || resp.MessageID != tc.answer || resp.ConversationID != child {
				t.Fatalf("answer %+v, lines %q; want %s, %q", resp, lines, tc.answer, tc.lines)
			}
		})
	}

	// Under a chosen ID each line has its derived ID, and the mail the
	// chosen one; with no body the last line is the mail.
	var log []sent
	req := inThread()
	chooseMessageID(req, chosen)
	if _, _, err := sendMailWithLines(keyless(), record(&log), req, parent, "task-d13-28", false, sendAgain{}); err != nil {
		t.Fatal(err)
	}
	if len(log) != 3 || log[0].id != parentLineMessageID(chosen) || log[1].id != taskLineMessageID(chosen) || log[2].id != chosen {
		t.Fatalf("IDs %+v", log)
	}
	log = nil
	req = inThread()
	chooseMessageID(req, chosen)
	if _, _, err := sendMailWithLines(keyless(), record(&log), req, parent, "task-d13-28", true, sendAgain{}); err != nil {
		t.Fatal(err)
	}
	if len(log) != 2 || log[0].id != parentLineMessageID(chosen) || log[1].id != chosen || log[1].body != "task: task-d13-28" {
		t.Fatalf("bodyless IDs %+v", log)
	}
}

// A send that fails after the thread exists names the thread and what did
// not go, and never asks to open the thread again.
func TestSendMailWithLinesFailure(t *testing.T) {
	const (
		child  = "22222222-3333-4444-8555-666666666666"
		parent = "11111111-2222-4333-8444-555555555555"
	)
	failAt := func(n int) mailRequestSender {
		calls := 0
		return func(r *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
			calls++
			if calls == n {
				return nil, errors.New("http 503")
			}
			return &awid.SendMessageResponse{ConversationID: child, MessageID: "m"}, nil
		}
	}
	newThread := func() *awid.SendMessageRequest {
		return &awid.SendMessageRequest{Subject: "Fix", Body: "Hello", ToStableID: "did:aw:person", NewConversation: true, ConversationID: child}
	}
	for _, tc := range []struct {
		name         string
		req          *awid.SendMessageRequest
		parent, task string
		at           int
		want         []string
		not          []string
	}{
		{"the task line after the parent opened it", newThread(), parent, "t", 2, []string{"thread " + child + " exists (its parent line opened it)", "the task line, the mail", "aweb mail send --conversation-id " + child + " --task t --body-file FILE"}, []string{"send it again"}},
		{"the mail after the parent and the task", newThread(), parent, "t", 3, []string{"thread " + child + " exists", "not sent, or not known to be sent: the mail.", "aweb mail send --conversation-id " + child + " --body-file FILE"}, []string{"the task line"}},
		{"the task line after the mail opened it", newThread(), "", "t", 2, []string{"thread " + child + " exists (the mail opened it)", "to be sent: the task line.", "aweb mail send --conversation-id " + child + " --task t\n"}, []string{"the task line, the mail"}},
		{"the mail in a thread", &awid.SendMessageRequest{Body: "Hello", ConversationID: child}, "", "t", 2, []string{"the task line is in thread " + child + "; not sent, or not known to be sent: the mail."}, []string{"open"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := sendMailWithLines(keyless(), failAt(tc.at), tc.req, tc.parent, tc.task, false, sendAgain{})
			if err == nil {
				t.Fatal("no error")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q lacks %q", err, want)
				}
			}
			for _, not := range tc.not {
				if strings.Contains(err.Error(), not) {
					t.Errorf("%q says %q", err, not)
				}
			}
		})
	}
	// The opening's own failure opened nothing: it is the send's error.
	if _, _, err := sendMailWithLines(keyless(), failAt(1), newThread(), parent, "t", false, sendAgain{}); err == nil || strings.Contains(err.Error(), "exists") {
		t.Fatalf("the opening's failure: %v", err)
	}
}

// What a command of `aweb thread` could not send, `aweb mail` cannot send
// either: the command for the rest is the thread's own, with each word that the
// first one was given.
func TestTheRestOfAThreadCommandIsItsOwnCommand(t *testing.T) {
	const (
		child  = "22222222-3333-4444-8555-666666666666"
		parent = "11111111-2222-4333-8444-555555555555"
		chosen = "33333333-4444-4555-8666-777777777777"
	)
	questions := questionFlags{asked: []awid.ThreadQuestion{{Text: "Which day?", Choices: []string{"Monday", "It's Friday"}}, {Text: "Go?", Choices: []string{"Yes"}}}}
	one := questionFlags{asked: questions.asked[:1]}
	asked := ` --question 'Which day?' --choice Monday --choice 'It'\''s Friday'`
	points, err := pointsLine([]threadPoint{{Name: "Read <it>", Done: true}, {Name: "Ship"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		questions *questionFlags
		text      string
		line      threadLine
		went      int
		want      []string
	}{
		{"open, after the parent line", &questions, "Context.", threadLine{}, 1, []string{
			"aweb mail send --team x --conversation-id " + child + " --task t --message-id " + taskLineMessageID(chosen),
			"aweb thread ask --team x --conversation-id " + child + asked + " --question 'Go?' --choice Yes --message-id " + chosen + " --body-file FILE"}},
		{"open, one question and no text", &one, "", threadLine{}, 2, []string{
			"aweb thread ask --team x --conversation-id " + child + asked + " --message-id " + chosen}},
		{"update, before the points", nil, "News.", points, 0, []string{
			"aweb thread update --team x --conversation-id " + child + " --done 'Read <it>' --point Ship --message-id " + chosen + " --body-file FILE"}},
		{"update, after the points", nil, "News.", points, 1, []string{
			"aweb thread update --team x --conversation-id " + child + " --message-id " + chosen + " --body-file FILE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			went := 0
			send := func(*awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
				if went == tc.went {
					return nil, errors.New("http 503")
				}
				went++
				return &awid.SendMessageResponse{ConversationID: child, MessageID: "m"}, nil
			}
			mail := personMail{text: tc.text, act: &awid.ThreadAct{Act: awid.ThreadUpdate}}
			if tc.questions != nil {
				if err := tc.questions.ask(&mail); err != nil {
					t.Fatal(err)
				}
			}
			again := sendAgain{mailbox: " --team x", asked: mail.asked, noText: mail.noText}
			req := &awid.SendMessageRequest{Body: mail.text + mail.after, ThreadAct: mail.act, ConversationID: child, MessageID: chosen, SettleByMessageID: true}
			var err error
			if tc.line.name != "" {
				_, _, err = sendMailAfterLine(keyless(), send, req, tc.line, again)
			} else {
				req.Subject, req.NewConversation = "Fix", true
				_, _, err = sendMailWithLines(keyless(), send, req, parent, "t", false, again)
			}
			if err == nil {
				t.Fatal("no error")
			}
			_, commands, _ := strings.Cut(err.Error(), "only what is missing, into that thread:\n\n  ")
			commands, _, _ = strings.Cut(commands, "\n\n")
			if got := strings.Split(commands, "\n  "); !slices.Equal(got, tc.want) {
				t.Fatalf("the rest is sent by\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// keyless is a client that has no key: it signs no mail, so a command of it
// chooses no message ID.
func keyless() messaging { return messaging{Client: &aweb.Client{Client: &awid.Client{}}} }

// asOlderClient makes the commands that run until the function that it gives
// back is called send a line by hand, as a client before the check did.
func asOlderClient() func() {
	refuseHandLines = false
	return func() { refuseHandLines = true }
}

// The help of each command that refuses an agent's line names each line that
// the check refuses, and what sends it.
func TestHelpNamesTheRefusedLines(t *testing.T) {
	for name, long := range map[string]string{"send": newMailSendCmd().Long, "reply": newMailReplyCmd().Long, "ask": newMailAskCmd().Long} {
		if !strings.Contains(long, handLinesHelp) {
			t.Errorf("the help of mail %s does not name the lines that it refuses", name)
		}
		if waits := strings.Contains(long, waitingLineHelp); waits != (name != "ask") {
			t.Errorf("the help of mail %s names a waiting line: %v", name, waits)
		}
	}
	for body, key := range map[string]string{
		"task: fix": "task:", "parent: none": "parent:", "state: working": "state: working", "state: read": "state: read",
		"agent: weasley-fix | The fix": "agent:", "starting: luna-threads | Threads": "starting:",
	} {
		if handLineRefusal(body, unknownConversation, false) == nil || !strings.Contains(handLinesHelp, key) {
			t.Errorf("%q: the check and the help do not agree that it is refused", body)
		}
	}
}
