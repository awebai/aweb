package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// madeThreads is an agent's threads with its person, that change by chance.
type madeThreads struct {
	*keptWorld
	chance *rand.Rand
	// now is the time since the first thread began, and newest the thread of
	// the newest mail, whose time is newestAt.
	now, newestAt time.Duration
	newest        int
	// asks and words are, of each thread, its questions and the person's mails.
	asks, words map[int][]string
	// said is what happened, for a test that fails.
	said []string
}

func (m *madeThreads) one(from []string) string {
	if len(from) == 0 {
		return ""
	}
	return from[m.chance.IntN(len(from))]
}

// thread is one of the threads that are there.
func (m *madeThreads) thread() int { return m.chance.IntN(len(m.listed)) }

// lineBodies are the lines of an agent's thread that say something to a count,
// and some that say nothing to it.
func (m *madeThreads) lineBody() string {
	const box = "points: The list\n<items boxes>\n  <item%s>The first</item>\n  <item done>The last</item>\n</items>"
	return []func() string{
		func() string { return "parent: " + threadID(m.thread()) },
		func() string { return "parent: " + threadID(m.thread()) },
		func() string { return "parent: none" },
		func() string { return "task: task-" + fmt.Sprint(m.chance.IntN(3)) },
		func() string { return "task: none" },
		func() string { return fmt.Sprintf(box, "") },
		func() string { return fmt.Sprintf(box, " done") },
		func() string { return "dropped: Not needed." },
		func() string { return "moved: " + threadID(m.thread()) },
		func() string { return "title: Another name" },
		func() string { return "state: working" },
		func() string { return "state: idle" },
		func() string { return "thinking: I look at it" },
	}[m.chance.IntN(13)]()
}

// happens makes one thing happen in the threads. Some mails come late: a mail of
// their thread that is newer is there already.
func (m *madeThreads) happens(t *testing.T, home standinghome.Home) {
	t.Helper()
	n, mail := m.thread(), madeMail{to: m.person, body: "Some words."}
	mail.after = m.now
	// Of 28 kinds, the last 11 are the agent's plain words.
	kind := m.chance.IntN(28)
	// The new mails of the person are not verified for some time, and then all
	// are. Meanwhile they write more.
	if m.chance.IntN(5) == 0 {
		if m.inactive == "" {
			m.inactive = m.person
		} else {
			m.activate()
		}
		m.said = append(m.said, fmt.Sprintf("now %s: new mails of the person are verified: %t", m.now, m.inactive == ""))
	}
	if m.inactive != "" && m.chance.IntN(2) == 0 {
		kind = 7
	}
	fresh := len(m.listed) < 7 && m.chance.IntN(5) == 0
	if fresh {
		n = len(m.listed)
	} else if m.now-m.newestAt < time.Minute && m.chance.IntN(3) == 0 {
		n, mail.after = m.newest, max(time.Second, m.newestAt-time.Duration(m.chance.IntN(50))*time.Second)
		kind = m.chance.IntN(17)
	}
	switch {
	case fresh && kind < 6:
		// A new thread that starts under another one.
		mail.body = "parent: " + threadID(m.thread())
		if line, ok := awid.ThreadLineOfBody(mail.body); ok && kind < 3 {
			mail.line = &line
		}
	case fresh:
	case kind < 7:
		// A line, typed, or of an older client, which only its body says.
		mail.body = m.lineBody()
		if line, ok := awid.ThreadLineOfBody(mail.body); ok && kind < 5 {
			mail.line = &line
		}
	case kind < 10:
		mail.fromPerson = true
	case kind == 10:
		mail.fromPerson, mail.act = true, &awid.ThreadAct{Act: awid.ThreadResolve}
	case kind == 11:
		mail.fromPerson, mail.act = m.chance.IntN(2) == 0, &awid.ThreadAct{Act: awid.ThreadReopen}
	case kind == 12:
		mail.act = &awid.ThreadAct{Act: awid.ThreadResolve}
	case kind == 13:
		mail.act = &awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes", "No"}, V: awid.ThreadAskV2}
	case kind == 14 && len(m.asks[n]) > 0:
		mail.act = &awid.ThreadAct{Act: awid.ThreadWithdraw, Question: m.one(m.asks[n])}
	case kind == 15 && len(m.asks[n]) > 0:
		mail.fromPerson, mail.act = true, &awid.ThreadAct{Act: awid.ThreadAnswer, Question: m.one(m.asks[n]), Choice: 1, Text: "Yes"}
	case kind == 16 && len(m.words[n]) > 0:
		// The receipt goes through the client, which takes the count out.
		mail.body = "state: read"
		mail.line = readReceipt(mail.body, m.one(m.words[n]))
		if _, err := m.messaging(home).SendMessageByIdentity(t.Context(), &awid.SendMessageRequest{ConversationID: threadID(n), Body: mail.body, ThreadLine: mail.line}); err == nil {
			t.Fatal("the test's service took a mail")
		}
	}
	if mail.act != nil {
		mail.body = "I say it."
	}
	id := m.put(t, n, mail)
	if mail.after >= m.newestAt {
		m.newest, m.newestAt = n, mail.after
	}
	if mail.act != nil && mail.act.Act == awid.ThreadAsk {
		m.asks[n] = append(m.asks[n], id)
	}
	if mail.fromPerson {
		m.words[n] = append(m.words[n], id)
	}
	m.said = append(m.said, fmt.Sprintf("now %s: thread %d, at %s: %q, person %t, act %+v, typed %t", m.now, n, mail.after, mail.body, mail.fromPerson, mail.act, mail.line != nil))
}

// passes is time that goes by: the times that home keeps are then older.
func (m *madeThreads) passes(t *testing.T, home standinghome.Home, by time.Duration) {
	t.Helper()
	m.now += by
	path := standinghome.BesidePath(home.Root, keptThreadsFile)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	var file keptThreads
	if err != nil || json.Unmarshal(data, &file) != nil {
		t.Fatalf("what is kept: %v, %s", err, data)
	}
	for id, kept := range file.Threads {
		kept.ReadAt = kept.ReadAt.Add(-by)
		file.Threads[id] = kept
	}
	for id := range file.Received {
		file.Received[id] = file.Received[id].Add(-by)
	}
	if data, err = json.Marshal(file); err != nil || os.WriteFile(path, data, 0o600) != nil {
		t.Fatal(err)
	}
}

// walked is all that a card of the thread n reads of the threads around it, what
// a resolve of it reads, and how many threads both read whole.
type walked struct {
	threads  []countedThread
	untold   []untoldThing
	children []openChild
}

func (m *madeThreads) walk(t *testing.T, home standinghome.Home, n int, resolve bool) (walked, int) {
	t.Helper()
	m.whole = nil
	ctx, c, id := t.Context(), m.messaging(home), threadID(n)
	rows, state, err := checkThread(ctx, c, id, fetchConversation(ctx, c, id), nil)
	if err != nil {
		t.Fatal(err)
	}
	root := countedThreadOf(id, "", rows, state, m.person, c.identity(), time.Now())
	threads, untold, _ := readThreadsUnder(ctx, c, root, m.person, true, func() (*awid.ConversationsResponse, error) { return listMailThreadRows(ctx, c, childPageSize, "") })
	answer := walked{untold: untold}
	for i, thread := range threads {
		if i > 0 {
			thread = countedUnder(*thread)
		}
		answer.threads = append(answer.threads, *thread)
	}
	if resolve {
		if answer.children, err = openChildrenOf(ctx, c, id, state.ParentConversationID, m.person, root.began); err != nil {
			t.Fatal(err)
		}
	}
	reads := 0
	for _, times := range m.reads(t) {
		reads += times
	}
	return answer, reads - 1
}

// verdict is what is owed in the walk's thread, beside the Tasks and the agents
// that a card reads each time.
func (w walked) verdict(tasks map[string]cardTask, agents []statusRow) string {
	tree := &threadTree{tasks: tasks, agents: agents}
	for i := range w.threads {
		tree.threads = append(tree.threads, &w.threads[i])
	}
	owed, untold := tree.debts(tree.threads[0])
	if len(owed)+len(untold)+len(w.untold) == 0 {
		return "nothing is owed"
	}
	return debtsSaid(owed, append(untold, w.untold...))
}

// A message whose sender is not active is not counted as the person's. When they
// are active again, it waits, and no row changed: so its thread is not kept.
func TestAMessageThatIsVerifiedLaterIsOwed(t *testing.T) {
	w := newKeptWorld(t)
	w.personKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("p", 32)))
	w.person = awid.ComputeDIDKey(w.personKey.Public().(ed25519.PublicKey))
	home := agentSeat(t, leadRecord())
	w.say(t, 1, 0, w.person, "I start.")
	w.say(t, 2, 1, w.person, "parent: "+threadID(1))
	w.say(t, 3, 70, w.person, "News.")
	w.inactive = w.person
	w.put(t, 2, madeMail{after: 2 * time.Minute, fromPerson: true, body: "Is it done?"})
	m := &madeThreads{keptWorld: w}
	for _, want := range []string{"nothing is owed", "thread " + threadID(2)} {
		if got, _ := m.walk(t, home, 1, false); got.verdict(nil, nil) != want {
			t.Errorf("with the sender %q not active: %q; want %q", w.inactive, got.verdict(nil, nil), want)
		}
		w.activate()
	}
}

// For many made-up threads, what a card and a resolve say with the kept counts
// is what they say by whole reads: a line of an older client, a message that
// waits, a reopen, a new thread under one that was counted, a mail that comes
// late, a sender whose mails are verified only later, a receipt, and what a Task
// and an agent do meanwhile.
func TestKeptCountsSayWhatWholeReadsSay(t *testing.T) {
	const worlds, steps = 8, 30
	withKept, withNone, verdicts := 0, 0, map[string]int{}
	for seed := range uint64(worlds) {
		w := newKeptWorld(t)
		w.newestFirst = true
		w.personKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("p", 32)))
		w.person = awid.ComputeDIDKey(w.personKey.Public().(ed25519.PublicKey))
		m := &madeThreads{keptWorld: w, chance: rand.New(rand.NewPCG(seed, 0)), asks: map[int][]string{}, words: map[int][]string{}}
		// The home of no agent keeps no counts.
		home, none := agentSeat(t, leadRecord()), standinghome.Home{Root: t.TempDir()}
		m.put(t, 0, madeMail{to: m.person, body: "I start."})
		for step := range steps {
			m.passes(t, home, time.Duration(m.chance.IntN([]int{100, 900}[m.chance.IntN(2)]))*time.Second)
			m.happens(t, home)
			tasks, agents := map[string]cardTask{}, []statusRow{}
			for i := range 3 {
				item := fmt.Sprintf("task-%d", i)
				tasks[item] = cardTask{Item: item, Read: taskRead, Name: ptr("The count"), State: ptr(m.one([]string{taskInProgress, "done"}))}
				var agent statusRow
				if err := json.Unmarshal(fmt.Appendf(nil, `{"instance":%q,"liveState":%q,"forThread":{"conversationId":%q}}`, item, m.one([]string{liveStateWorking, "stopped"}), threadID(m.thread())), &agent); err != nil {
					t.Fatal(err)
				}
				agents = append(agents, agent)
			}
			n, resolve := m.thread(), step%4 == 0
			got, reads := m.walk(t, home, n, resolve)
			want, whole := m.walk(t, none, n, resolve)
			withKept, withNone = withKept+reads, withNone+whole
			said, right := got.verdict(tasks, agents), want.verdict(tasks, agents)
			verdicts[right]++
			if said != right || !reflect.DeepEqual(got, want) {
				t.Fatalf("world %d, the thread %d: with the kept counts %q, by whole reads %q\n%+v\n%+v\n%s", seed, n, said, right, got, want, strings.Join(m.said, "\n"))
			}
		}
	}
	t.Logf("%d whole reads with the kept counts, %d with none; nothing owed %d times, and %d other verdicts", withKept, withNone, verdicts["nothing is owed"], len(verdicts)-1)
	if withKept*5 > withNone*4 || verdicts["nothing is owed"] < 2*worlds || len(verdicts) < 2*worlds {
		t.Error("the threads show too little")
	}
}
