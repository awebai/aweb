//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

var (
	askedColour = awid.ThreadQuestion{Text: "Which colour?", Choices: []string{"Red", "Blue"}}
	askedSize   = awid.ThreadQuestion{Text: "Which size?", Choices: []string{"Small", "Large"}}
)

// A wrong use of a verb is refused before anything is read or sent, and the
// refusal names the right one.
func TestThreadVerbsRefuseAWrongUse(t *testing.T) {
	const thread = "11111111-2222-3333-4444-555555555555"
	long := strings.Repeat("a", 61)
	news := filepath.Join(t.TempDir(), "news")
	if err := os.WriteFile(news, []byte("The build runs."), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args       []string
		code, says string
	}{
		"ask in no thread":            {[]string{"ask", "--question", "Go?", "--choice", "Yes"}, "error", "aweb thread open"},
		"ask in what is no thread":    {[]string{"ask", "--conversation-id", "x", "--question", "Go?", "--choice", "Yes"}, "error", "is not a conversation ID"},
		"ask nothing":                 {[]string{"ask", "--conversation-id", thread, "--body-file", news}, "error", "aweb thread update"},
		"a choice before a question":  {[]string{"ask", "--conversation-id", thread, "--choice", "Yes", "--question", "Go?"}, "error", "give the --question before its choices"},
		"a question of no choice":     {[]string{"ask", "--conversation-id", thread, "--question", "Go?", "--choice", "Yes", "--question", "When?"}, "error", "question 2: give one line"},
		"six questions":               {append([]string{"ask", "--conversation-id", thread}, repeated(6, "--question", "Go?", "--choice", "Yes")...), "error", "at most five questions"},
		"open with no title":          {[]string{"open", "--parent", "none", "--task", "none", "--body-file", news}, "error", "give the thread's title"},
		"open with a long title":      {[]string{"open", "--title", long, "--parent", "none", "--task", "none", "--body-file", news}, codeTitleInvalid, "at most 60 characters"},
		"open with no parent":         {[]string{"open", "--title", "The count", "--task", "none", "--body-file", news}, "error", "--parent <conversation_id|none>"},
		"open with no Task":           {[]string{"open", "--title", "The count", "--parent", "none", "--body-file", news}, "error", "--task <slug|none>"},
		"open with nothing in it":     {[]string{"open", "--title", "The count", "--parent", "none", "--task", "none"}, "error", "a new thread needs a message, --body-file, or a question"},
		"news of nothing":             {[]string{"update", "--conversation-id", thread}, "error", "--point and --done"},
		"a point of two lines":        {[]string{"update", "--conversation-id", thread, "--point", "One\nTwo"}, codePointInvalid, "one line of plain text"},
		"too many points":             {append([]string{"update", "--conversation-id", thread}, repeated(41, "--point", "One")...), codePointInvalid, "at most 40 points, and this one has 41"},
		"a plan of nothing":           {[]string{"plan", "--conversation-id", thread, "--sign-off"}, "error", "give the plan"},
		"a long title":                {[]string{"title", "--conversation-id", thread, "--title", long}, codeTitleInvalid, "nothing was sent"},
		"a title of two lines":        {[]string{"title", "--conversation-id", thread, "--title", "The\ncount"}, codeTitleInvalid, "one line"},
		"news that starts as a title": {[]string{"update", "--conversation-id", thread, "--body", "title: The count"}, "line_by_hand", "aweb thread title --conversation-id"},
		"news that starts as points":  {[]string{"update", "--conversation-id", thread, "--body", "points: One"}, "line_by_hand", "aweb thread update --conversation-id"},
		"news of points on more rows": {[]string{"update", "--conversation-id", thread, "--body", "points:\n- one\n- two"}, "line_by_hand", "aweb thread update --conversation-id"},
		"a thread of points":          {[]string{"open", "--title", "The count", "--parent", "none", "--task", "none", "--body", "points:\n- one\n- two"}, "line_by_hand", "the person would see no message"},
		"a thread that is a view":     {[]string{"open", "--title", "The count", "--parent", "none", "--task", "none", "--body", "\nview:\n<box/>"}, "line_by_hand", "aweb mail send --conversation-id <id>, as a mail of its own"},
		"no message ID":               {[]string{"update", "--conversation-id", thread, "--body-file", news, "--message-id", "x"}, "error", "--message-id must be a lowercase UUID"},
		"a question that is a line":   {[]string{"ask", "--conversation-id", thread, "--question", "dropped: Is it?", "--choice", "Yes"}, "line_by_hand", "aweb mail send"},
		"a plan that is a state":      {[]string{"plan", "--conversation-id", thread, "--body", "state: idle"}, "line_by_hand", "aweb mail state"},
	} {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append([]string{"--json", "thread"}, c.args...), &stdout, &stderr)
		var got struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil || exit == 0 || got.Error.Code != c.code || !strings.Contains(got.Error.Message, c.says) {
			t.Errorf("%s: exit %d: %s %s; want %s with %q", name, exit, stdout.String(), stderr.String(), c.code, c.says)
		}
	}
}

func repeated(n int, args ...string) []string {
	var all []string
	for range n {
		all = append(all, args...)
	}
	return all
}

// One question is the ask that each client knows, and more are one ask, whose
// body says them all.
func TestAskOfQuestions(t *testing.T) {
	for name, c := range map[string]struct {
		text  string
		asked []awid.ThreadQuestion
		body  string
		act   awid.ThreadAct
	}{
		"one": {"", []awid.ThreadQuestion{askedColour}, "Which colour?\n\n1. Red\n2. Blue\n",
			awid.ThreadAct{Act: awid.ThreadAsk, Choices: askedColour.Choices, V: awid.ThreadAskV2}},
		"one after a text": {"It is ready.", []awid.ThreadQuestion{askedColour}, "It is ready.\n\nWhich colour?\n\n1. Red\n2. Blue\n",
			awid.ThreadAct{Act: awid.ThreadAsk, Choices: askedColour.Choices, V: awid.ThreadAskV2}},
		"two": {"", []awid.ThreadQuestion{askedColour, askedSize}, "1. Which colour?\n   1. Red\n   2. Blue\n2. Which size?\n   1. Small\n   2. Large\n",
			awid.ThreadAct{Act: awid.ThreadAsk, Questions: []awid.ThreadQuestion{askedColour, askedSize}, V: awid.ThreadAskV3}},
		"two after a text": {"It is ready.", []awid.ThreadQuestion{askedColour, askedSize}, "It is ready.\n\n1. Which colour?\n   1. Red\n   2. Blue\n2. Which size?\n   1. Small\n   2. Large\n",
			awid.ThreadAct{Act: awid.ThreadAsk, Questions: []awid.ThreadQuestion{askedColour, askedSize}, V: awid.ThreadAskV3}},
	} {
		mail := personMail{text: c.text}
		if err := (&questionFlags{asked: c.asked}).ask(&mail); err != nil || mail.text+mail.after != c.body || !reflect.DeepEqual(*mail.act, c.act) {
			t.Errorf("%s: %q %+v, %v; want %q %+v", name, mail.text+mail.after, mail.act, err, c.body, c.act)
		}
	}
}

// The state of several questions: what each says, what came before them, and
// the answers in words, for a person and for --json.
func TestSeveralQuestionsState(t *testing.T) {
	person, agent, _, binding := stateWorld()
	asked := []awid.ThreadQuestion{askedColour, askedSize}
	withBody := func(message awid.InboxMessage, body string) awid.InboxMessage {
		said, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		message.SignedPayload = strings.Replace(message.SignedPayload, `"body":""`, `"body":`+string(said), 1)
		return message
	}
	ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Questions: asked, V: awid.ThreadAskV3})
	body := "It is ready.\n\n" + numberedQuestions(asked)
	for said, want := range map[string]*string{body: ptr("It is ready."), numberedQuestions(asked): ptr(""), "Something else.": nil} {
		state := threadStateOf("thread", []awid.InboxMessage{withBody(ask, said)}, binding)
		q := state.open()
		if q == nil || q.V != 3 || *q.Text != said || !reflect.DeepEqual(q.Intro, want) || len(q.Choices) != 0 || q.Choices == nil || !reflect.DeepEqual(q.asked(), asked) {
			t.Errorf("the ask with the body %q: %+v; want what came before %v", said, q, want)
		}
	}
	answers := []awid.ThreadQuestionAnswer{{Choice: 2, Text: "Blue"}, {Text: "Medium.\nOr large."}}
	answer := threadMailOf("a", person, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: "q", Answers: answers})
	open, answered := threadStateOf("thread", []awid.InboxMessage{withBody(ask, body)}, binding), threadStateOf("thread", []awid.InboxMessage{withBody(ask, body), answer}, binding)
	said, err := json.Marshal(answered.Questions[0])
	if want := `{"message_id":"q","to":"did:aw:person","v":3,"text":"It is ready.\n\n1. Which colour?\n   1. Red\n   2. Blue\n2. Which size?\n   1. Small\n   2. Large\n","choices":[],"state":"answered","closed_by":"a",` +
		`"parts":[{"text":"Which colour?","choices":["Red","Blue"],"answer":{"choice":2,"text":"Blue"}},{"text":"Which size?","choices":["Small","Large"],"answer":{"text":"Medium.\nOr large."}}],"intro":"It is ready."}`; err != nil || string(said) != want {
		t.Errorf("--json: %s, %v; want %s", said, err, want)
	}
	if got, want := formatThreadState(open), "Open questions q\n1. Which colour?\n   1. Red\n   2. Blue\n2. Which size?\n   1. Small\n   2. Large\nAnswer them with: aweb mail answer q <a number for each>\n"; got != want {
		t.Errorf("the open questions: %q; want %q", got, want)
	}
	if got, want := formatThreadState(answered), "Questions q were answered:\n1. Which colour?\n   2. Blue\n2. Which size?\n   Medium.\n   Or large.\n"; got != want {
		t.Errorf("the answered questions: %q; want %q", got, want)
	}
	if err := closedRefusal(&answered.Questions[0]); !strings.Contains(err.Error(), "these questions are answered already: message a") {
		t.Errorf("a second answer: %v", err)
	}
}

// What a person gives as answers, and the act that it makes: the words of a
// choice are the question's own.
func TestAnswersGiven(t *testing.T) {
	file := func(contents string) string {
		path := filepath.Join(t.TempDir(), "answers.json")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	several := &threadQuestion{MessageID: "q", V: 3, Choices: []string{}, Parts: []threadQuestionPart{
		{ThreadQuestion: askedColour}, {ThreadQuestion: askedSize}}}
	one := &threadQuestion{MessageID: "q", V: 2, Choices: askedColour.Choices}
	for name, c := range map[string]struct {
		question *threadQuestion
		numbers  []string
		file     string
		answers  []awid.ThreadQuestionAnswer
		body     string
		refusal  string
	}{
		"a number for each":    {several, []string{"2", "1"}, "", []awid.ThreadQuestionAnswer{{Choice: 2, Text: "Blue"}, {Choice: 1, Text: "Small"}}, "1. Which colour?\n   2. Blue\n2. Which size?\n   1. Small\n", ""},
		"a file":               {several, nil, file(`[{"choice": 2}, {"text": " Medium.\r\nOr large.\n"}]`), []awid.ThreadQuestionAnswer{{Choice: 2, Text: "Blue"}, {Text: "Medium.\nOr large."}}, "1. Which colour?\n   2. Blue\n2. Which size?\n   Medium.\n   Or large.\n", ""},
		"a choice's own words": {several, nil, file(`[{"choice": 2, "text": "Blue"}, {"choice": 1, "text": " "}]`), []awid.ThreadQuestionAnswer{{Choice: 2, Text: "Blue"}, {Choice: 1, Text: "Small"}}, "1. Which colour?\n   2. Blue\n2. Which size?\n   1. Small\n", ""},
		"other words given":    {several, nil, file(`[{"choice": 2}, {"choice": 1, "text": "but only in the header"}]`), nil, "", `question 2: choice 1 is "Small", and the other words that you gave with it would be lost`},
		"one, and other words": {one, nil, file(`[{"choice": 2, "text": "Red"}]`), nil, "", `choice 2 is "Blue", and the other words`},
		"one of two":           {several, []string{"2"}, "", nil, "", "message q asks 2 questions, and you gave 1 answer: answer each one, in order"},
		"three of two":         {several, []string{"1", "1", "1"}, "", nil, "", "you gave 3 answers"},
		"no such choice":       {several, []string{"1", "3"}, "", nil, "", "question 2: give the number of a choice, from 1 to 2"},
		"no words":             {several, nil, file(`[{"choice": 2}, {"text": " "}]`), nil, "", "question 2: give your words"},
		"a word for a number":  {several, []string{"blue", "1"}, "", nil, "", `"blue" is not the number of a choice`},
		"numbers and a file":   {several, []string{"1"}, file(`[]`), nil, "", "or --answers-file"},
		"neither":              {several, nil, "", nil, "", "or --answers-file"},
		"a file with no list":  {several, nil, file(`{"choice": 2}`), nil, "", "is not a JSON list"},
		"a file of two lists":  {several, nil, file(`[{"choice": 2}] []`), nil, "", "is not a JSON list"},
		"a file with a field":  {several, nil, file(`[{"choice": 2, "why": "x"}, {"choice": 1}]`), nil, "", "is not a JSON list"},
		"one question":         {one, []string{"2"}, "", nil, "2. Blue", ""},
		"one, in words":        {one, nil, file(`[{"text": "Green"}]`), nil, "", "to answer in words, write in its thread"},
		"two for one question": {one, []string{"1", "2"}, "", nil, "", "asks 1 question, and you gave 2 answers"},
	} {
		given, err := answersGiven(c.numbers, c.file)
		var act awid.ThreadAct
		var body string
		if err == nil {
			act, body, err = c.question.answerOf(given)
		}
		if c.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("%s: %v; want %q", name, err, c.refusal)
			}
			continue
		}
		if err != nil || !act.Valid() || body != c.body || !reflect.DeepEqual(act.Answers, c.answers) {
			t.Errorf("%s: %+v %q, %v; want %+v %q", name, act, body, err, c.answers, c.body)
		}
	}
}

// The points update that the verb writes is read back as it was given.
func TestPointsLine(t *testing.T) {
	points := []threadPoint{{Name: "The card"}, {Name: `"A" & <b> 1 < 2`, Done: true}, {Name: "`code` and *stars*"}}
	line, err := pointsLine(points)
	if err != nil || line.name != "points" || threadLineKey(line.body) != "points" {
		t.Fatalf("the line: %+v, %v", line, err)
	}
	if read, ok := updateListOf(line.body); !ok || !reflect.DeepEqual(read, points) {
		t.Fatalf("read back: %+v; want %+v", read, points)
	}
	for _, bad := range []string{"", "One\nTwo"} {
		if _, err := pointsLine([]threadPoint{{Name: "One"}, {Name: bad}}); tieRefusalCode(t, err) != codePointInvalid {
			t.Errorf("the point %q: %v", bad, err)
		}
	}
}

// A sign-off waits for the thread's own open points, and not for a Task's
// steps.
func TestCheckNoOpenPoint(t *testing.T) {
	person, agent, _, _ := stateWorld()
	thread := func(rows ...awid.InboxMessage) threadMatter { return matterOfRows(resolveRows(person, agent, rows...)) }
	err := checkNoOpenPoint(thread())
	var r *refusal
	if !errors.As(err, &r) || r.code != codeOpenPoints || !strings.Contains(r.message, "2 open points in this thread: One, Three.") || !reflect.DeepEqual(r.fields["points"], []string{"One", "Three"}) {
		t.Errorf("open points: %v", err)
	}
	if err := checkNoOpenPoint(thread(plainMailOf("m2", agent, person, "task: task-1"))); err != nil {
		t.Errorf("a thread with a Task: %v", err)
	}
	if err := checkNoOpenPoint(thread(plainMailOf("m2", agent, person, "points: \n<items boxes>\n<item done>One</item>\n</items>"))); err != nil {
		t.Errorf("no open point: %v", err)
	}
}

// verbsWorld is the real service with a person, their agent "lead" with an
// organisation of its own, and the agent "helper".
type verbsWorld struct {
	helperWorld
	t        *testing.T
	org      coordinatorsOrg
	personID string
	// mail and verb run a mail command and a thread command of the lead.
	mail, verb func(...string) commandRun
}

func newVerbsWorld(t *testing.T) verbsWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	h := newHelperWorld(t, ctx)
	seat, mail := h.newSeat("lead")
	o := newCoordinatorsOrg(t, "")
	o.answer(t, "rows", []any{})
	record := leadRecord()
	record["instance"], record["topLevelThreads"] = "lead", true
	record["workspace"] = map[string]any{"deployment": o.folder}
	writeAgentRecord(t, seat.Root, record)
	return verbsWorld{helperWorld: h, t: t, org: o, personID: h.w.person.Person.StableID, mail: mail, verb: func(args ...string) commandRun {
		return runCommandLine(t, h.w.op.stack.TXTResolver(), seat.Root, append([]string{"thread"}, args...)...)
	}}
}

func (w verbsWorld) sent(run commandRun) threadActAnswer {
	w.t.Helper()
	if run.exit != 0 {
		w.t.Fatalf("exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	var answer threadActAnswer
	if err := json.Unmarshal(run.stdout, &answer); err != nil {
		w.t.Fatalf("answer %s: %v", run.stdout, err)
	}
	return answer
}

func (w verbsWorld) mails(thread string) []awid.InboxMessage {
	w.t.Helper()
	return w.mail("show", "--conversation-id", thread).thread(w.t).Messages
}

func (w verbsWorld) card(thread string) threadCard {
	w.t.Helper()
	run := w.verb("card", "--conversation-id", thread)
	var card threadCard
	if err := json.Unmarshal(run.stdout, &card); err != nil || run.exit != 0 {
		w.t.Fatalf("the card: exit %d, %v: %s %s", run.exit, err, run.stdout, run.stderr)
	}
	return card
}

// refused checks that each of runs, commands of the lead on thread, is refused
// with code and says, and that none of them sends a mail.
func (w verbsWorld) refused(thread, code, says string, runs ...func() commandRun) {
	w.t.Helper()
	before := len(w.mails(thread))
	for i, run := range runs {
		answer := run()
		answer.refused(w.t, code)
		if !strings.Contains(string(answer.stdout), says) {
			w.t.Errorf("%s, run %d: %s; want it to say %q", code, i+1, answer.stdout, says)
		}
	}
	if got := len(w.mails(thread)); got != before {
		w.t.Fatalf("%s sent %d mails", code, got-before)
	}
}

// later is a command that is not run yet.
func later(run func(...string) commandRun, args ...string) func() commandRun {
	return func() commandRun { return run(args...) }
}

// On the real service: a thread opens in its place, with several questions
// that one answer closes, and one ask is open at a time.
func TestThreadOpenAndAskOnTheService(t *testing.T) {
	w := newVerbsWorld(t)
	parent := w.sent(w.verb("open", "--title", "The app", "--parent", "none", "--task", "none", "--body", "I start.")).ConversationID
	chosen := newMessageID(t)
	opens := later(w.verb, "open", "--title", "Colour and size", "--parent", parent, "--task", "task-1", "--body", "It is ready.", "--message-id", chosen,
		"--question", "Which colour?", "--choice", "Red", "--choice", "Blue", "--question", "Which size?", "--choice", "Small", "--choice", "Large")
	opened := w.sent(opens())
	thread, asked := opened.ConversationID, opened.MessageID
	// The same command again opens no second thread. In the same second its
	// result is "sent", as the first one's.
	if again := w.sent(opens()); asked != chosen || again.MessageID != chosen || again.ConversationID != thread || len(w.mails(thread)) != 3 {
		t.Fatalf("opened %+v, and again %+v", opened, again)
	}
	open := opened.Thread.open()
	if open == nil || open.V != 3 || !reflect.DeepEqual(open.asked(), []awid.ThreadQuestion{askedColour, askedSize}) || *open.Intro != "It is ready." || !reflect.DeepEqual(opened.LinesSent, []string{"parent", "task"}) {
		t.Fatalf("the opened thread: %+v", opened)
	}
	if got := w.card(thread); got.Title != "Colour and size" || got.ParentConversationID == nil || *got.ParentConversationID != parent || got.Task == nil || got.Task.Item != "task-1" ||
		got.Question == nil || len(got.Question.Parts) != 2 {
		t.Fatalf("the opened thread's card: %+v", got)
	}

	w.refused(thread, "question_open", "aweb mail withdraw "+asked,
		later(w.verb, "ask", "--conversation-id", thread, "--question", "Go?", "--choice", "Yes"),
		later(w.verb, "plan", "--conversation-id", thread, "--body", "The plan.", "--sign-off"))
	answers := filepath.Join(t.TempDir(), "answers.json")
	if err := os.WriteFile(answers, []byte(`[{"choice": 2}, {"text": "Medium.\nOr large."}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	w.refused(thread, "error", "asks 2 questions", later(w.person, "answer", asked, "2"))
	w.refused(thread, "error", "question 2: give the number of a choice, from 1 to 2", later(w.person, "answer", asked, "2", "3"))
	said := w.sent(w.person("answer", asked, "--answers-file", answers))
	want := []awid.ThreadQuestionAnswer{{Choice: 2, Text: "Blue"}, {Text: "Medium.\nOr large."}}
	for who, state := range map[string]threadState{"person": said.Thread, "agent": w.mail("show", "--conversation-id", thread, "--limit", "1").thread(t).Thread} {
		if q := state.Questions[0]; q.State != questionAnswered || q.ClosedBy != said.MessageID || !reflect.DeepEqual(q.answers(), want) {
			t.Fatalf("the %s reads %+v; want the answers %+v", who, q, want)
		}
	}
	if all := w.mails(thread); all[len(all)-1].Body != "1. Which colour?\n   2. Blue\n2. Which size?\n   Medium.\n   Or large.\n" {
		t.Fatalf("the answer's body: %q", all[len(all)-1].Body)
	}
	if again := w.sent(w.person("answer", asked, "--answers-file", answers)); again.MessageID != "" {
		t.Fatalf("the same answer again sent %s", again.MessageID)
	}
	w.refused(thread, "question_closed", said.MessageID, later(w.person, "answer", asked, "1", "1"))

	// The person's words answer the next ones, and the agent says so.
	asked = w.sent(w.verb("ask", "--conversation-id", thread, "--question", "Go?", "--choice", "Yes", "--question", "When?", "--choice", "Now")).MessageID
	words := w.person("send", "--conversation-id", thread, "--body", "Yes, and tomorrow.").thread(t).MessageID
	if q := w.sent(w.mail("answered", asked, "--by", words)).Thread.Questions[1]; q.State != questionAnswered || q.ClosedBy != words || q.Parts[0].Answer != nil {
		t.Fatalf("answered in words: %+v", q)
	}
}

// On the real service: news ends no message of the person, the points and the
// plan of a thread, and its title.
func TestThreadUpdatePlanAndTitleOnTheService(t *testing.T) {
	w := newVerbsWorld(t)
	thread := w.sent(w.verb("open", "--title", "The card", "--parent", "none", "--task", "none", "--body", "I start.")).ConversationID
	waits := w.person("send", "--conversation-id", thread, "--body", "Is it done?").thread(t).MessageID
	news := w.sent(w.verb("update", "--conversation-id", thread, "--body", "I look at it."))
	if got := w.card(thread); got.Message == nil || got.Message.MessageID != waits {
		t.Fatalf("the card after news: %+v; want the person's message %s", got.Message, waits)
	}
	if shown := w.mail("show", "--message-id", news.MessageID); !strings.Contains(string(shown.stdout), `"thread_act":{"act":"update"}`) {
		t.Fatalf("the news, shown: %s", shown.stdout)
	}
	all := w.mails(thread)
	if last := all[len(all)-1]; last.MessageID != news.MessageID || last.Body != "I look at it." || last.ThreadAct() == nil || last.ThreadAct().Act != awid.ThreadUpdate {
		t.Fatalf("the news: %+v", last)
	}
	w.mail("send", "--conversation-id", thread, "--body", "Not yet.").thread(t)
	if got := w.card(thread); got.Message != nil {
		t.Fatalf("the card after the answer: %+v", got.Message)
	}

	// The points of a thread with no Task, alone and beside news. A sign-off
	// waits for them.
	w.sent(w.verb("update", "--conversation-id", thread, "--point", "The card", "--done", "The list"))
	if got := w.card(thread); !reflect.DeepEqual(got.OpenPoints, []string{"The card"}) {
		t.Fatalf("the points: %+v", got.OpenPoints)
	}
	w.refused(thread, codeOpenPoints, "The card", later(w.verb, "plan", "--conversation-id", thread, "--body", "The plan.", "--sign-off"))
	answer := w.sent(w.verb("plan", "--conversation-id", thread, "--body", "The plan."))
	plan := answer.Thread.open()
	if plan == nil || plan.V != 2 || *plan.Text != "The plan.\n\nFeedback?" || !reflect.DeepEqual(plan.Choices, []string{"Looks right", "I have changes"}) {
		t.Fatalf("the plan: %+v", plan)
	}
	w.person("answer", plan.MessageID, "1").thread(t)
	update := later(w.verb, "update", "--conversation-id", thread, "--body", "The card is done.", "--done", "The card", "--done", "The list", "--message-id", newMessageID(t))
	both := w.sent(update())
	before := len(w.mails(thread))
	if again := w.sent(update()); again.MessageID != both.MessageID || len(w.mails(thread)) != before {
		t.Fatalf("news with points again: %+v", again)
	}
	if all := w.mails(thread); !reflect.DeepEqual(both.LinesSent, []string{"points"}) || all[len(all)-1].Body != "The card is done." || threadLineKey(all[len(all)-2].Body) != "points" {
		t.Fatalf("news with points: %+v", both)
	}
	answer = w.sent(w.verb("plan", "--conversation-id", thread, "--body", "The plan.", "--sign-off"))
	if plan = answer.Thread.open(); plan == nil || !reflect.DeepEqual(plan.Choices, []string{"Sign off", "Change it"}) {
		t.Fatalf("the sign-off: %+v", plan)
	}

	// A title, by the verb; by hand too while the switch is off.
	w.sent(w.verb("title", "--conversation-id", thread, "--title", "The card's time"))
	if got := w.card(thread); got.Title != "The card's time" {
		t.Fatalf("the title: %q", got.Title)
	}
	w.mail("send", "--conversation-id", thread, "--body", "title: By hand").thread(t)

	// The Task of a thread, when it is read, has its points.
	w.org.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"The count","state":"in_progress","waitsForPerson":false,"reason":null}'`))
	w.mail("send", "--conversation-id", thread, "--task", "task-1").thread(t)
	w.refused(thread, codePointsInTask, `"task":"task-1"`, later(w.verb, "update", "--conversation-id", thread, "--body", "News.", "--point", "One"))

	// A thread with another agent is none for a verb.
	agents := w.mail("send", "--to", "helper", "--subject", "To an agent", "--body", "Hello.").thread(t).ConversationID
	w.refused(agents, "not_your_person", w.personID+". To write in it: aweb mail send --conversation-id "+agents,
		later(w.verb, "update", "--conversation-id", agents, "--body", "News."),
		later(w.verb, "title", "--conversation-id", agents, "--title", "New"))
}

// On the real service, where threads close by themselves: a line that a verb
// writes is refused by hand, to the person alone, and a verb that the person
// would not see says where to go on.
func TestThreadVerbsWhereThreadsCloseOnTheService(t *testing.T) {
	w := newVerbsWorld(t)
	w.org.threadsClosing(t, true)
	thread := w.sent(w.verb("open", "--title", "The app", "--parent", "none", "--task", "none", "--body", "I start.")).ConversationID
	said := w.person("send", "--conversation-id", thread, "--body", "And now?").thread(t).MessageID
	w.refused(thread, codeTitleLineByHand, "aweb thread title --conversation-id "+thread,
		later(w.mail, "send", "--conversation-id", thread, "--body", "title: By hand"),
		later(w.mail, "reply", said, "--body", "title: By hand"))
	w.refused(thread, codePointsLineByHand, "aweb thread update --conversation-id "+thread,
		later(w.mail, "send", "--conversation-id", thread, "--body", "points: \n<items boxes>\n<item>One</item>\n</items>"),
		later(w.mail, "send", "--conversation-id", thread, "--body", "points:\n- One"))
	w.sent(w.verb("title", "--conversation-id", thread, "--title", "The colour"))
	agents := w.mail("send", "--to", "helper", "--subject", "To an agent", "--body", "Hello.").thread(t).ConversationID
	w.mail("send", "--conversation-id", agents, "--body", "title: Between agents").thread(t)

	// A thread that is closed takes news.
	closed := w.sent(w.verb("open", "--title", "The list", "--parent", thread, "--task", "none", "--body", "It is done.")).ConversationID
	if got := w.card(closed); got.Open == nil || *got.Open {
		t.Fatalf("the card of a thread with nothing owed: %+v", got)
	}
	w.sent(w.verb("update", "--conversation-id", closed, "--body", "One more thing."))

	w.person("resolve", closed).thread(t)
	w.refused(closed, codeThreadArchived, "--parent "+thread,
		later(w.verb, "update", "--conversation-id", closed, "--body", "News."),
		later(w.verb, "ask", "--conversation-id", closed, "--question", "Go?", "--choice", "Yes"),
		later(w.verb, "plan", "--conversation-id", closed, "--body", "The plan."))
	w.mail("send", "--conversation-id", thread, "--body", "moved: "+closed).thread(t)
	w.refused(thread, codeThreadMoved, "Send it there, with --conversation-id "+closed,
		later(w.verb, "update", "--conversation-id", thread, "--body", "News."),
		later(w.verb, "ask", "--conversation-id", thread, "--question", "Go?", "--choice", "Yes"))
}
