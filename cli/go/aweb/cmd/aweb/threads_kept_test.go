package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// keptWorld is an agent whose own mails to its person are signed, on a service
// that counts the reads of each thread. began is when its first thread began.
type keptWorld struct {
	threadService
	key           ed25519.PrivateKey
	agent, person string
	// personKey signs the person's mails, where person is its did:key.
	personKey ed25519.PrivateKey
	// made is how many mails were made.
	made int
	// inactive is the sender whose membership the service calls inactive, or "".
	inactive string
	began    time.Time
	client   *awid.Client
}

func newKeptWorld(t *testing.T) *keptWorld {
	t.Helper()
	w := &keptWorld{key: ed25519.NewKeyFromSeed(make([]byte, 32)), person: "did:aw:person", began: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}
	w.mails = map[string][]awid.InboxMessage{}
	w.agent = awid.ComputeDIDKey(w.key.Public().(ed25519.PublicKey))
	client, err := awid.NewWithIdentity(eventsProxyServing(t, w.ServeHTTP), w.key, w.agent)
	if err != nil {
		t.Fatal(err)
	}
	client.SetResolver(&recordingResolver{})
	w.client = client
	return w
}

func threadID(n int) string { return fmt.Sprintf("%08d-2222-4333-8444-555555555555", n) }

// madeMail is a mail that a test puts into a thread: of the agent, or of its
// person, at a time after began.
type madeMail struct {
	after      time.Duration
	fromPerson bool
	to, body   string
	act        *awid.ThreadAct
	line       *awid.ThreadLine
}

// say adds a mail of the agent to the thread n. The row of a new thread names to
// as the other party.
func (w *keptWorld) say(t *testing.T, n, minute int, to, body string) {
	t.Helper()
	w.put(t, n, madeMail{after: time.Duration(minute) * time.Minute, to: to, body: body})
}

// put adds mail to the thread n, in the order of the times, and changes the
// thread's row as the service does. A mail with a typed line is quiet: it does
// not move the row's last mail, and the row points at it, but for a `state:
// read`, a `thinking: ` and a `starting: ` line.
func (w *keptWorld) put(t *testing.T, n int, mail madeMail) string {
	t.Helper()
	id, key, from, to, alias := threadID(n), w.key, w.agent, mail.to, "sam"
	if mail.fromPerson {
		key, from, to, alias = w.personKey, w.person, w.agent, "pat"
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.made++
	env := &awid.MessageEnvelope{FromDID: from, ToDID: to, ToStableID: to, Type: "mail", Subject: fmt.Sprintf("Title %d", n), Body: mail.body, ThreadAct: mail.act, ThreadLine: mail.line,
		Timestamp: w.began.Add(mail.after).Format(time.RFC3339Nano), MessageID: fmt.Sprintf("%08d-%04d-4333-8444-666666666666", n, w.made), ConversationID: id}
	signature, err := awid.SignMessage(key, env)
	if err != nil {
		t.Fatal(err)
	}
	row := awid.InboxMessage{MessageID: env.MessageID, ConversationID: id, FromDID: from, ToDID: to, ToStableID: to, Subject: env.Subject, Body: mail.body,
		CreatedAt: env.Timestamp, Signature: signature, SigningKeyID: from, SignedPayload: awid.CanonicalJSON(env),
		SenderMembership: &awid.SenderMembership{TeamID: "crew:acme.com", State: "active", MemberDIDKey: from, MemberAlias: alias}}
	if from == w.inactive {
		row.SenderMembership.State = "inactive"
	}
	inOrder := func(a, b awid.InboxMessage) int { return syncTime(a.CreatedAt).Compare(syncTime(b.CreatedAt)) }
	w.mails[id] = append(w.mails[id], row)
	slices.SortStableFunc(w.mails[id], inOrder)
	i := slices.IndexFunc(w.listed, func(item awid.ConversationItem) bool { return item.ConversationID == id })
	if i < 0 {
		item := indexRow(id, threadIdentity{did: w.agent}, threadIdentity{stableID: mail.to})
		item.Title, item.FirstMessageID, item.LastMessageAt, item.ThreadLines = env.Subject, env.MessageID, env.Timestamp, &[]awid.InboxMessage{}
		i, w.listed = len(w.listed), append(w.listed, item)
	}
	item := &w.listed[i]
	switch line := mail.line; {
	case line == nil:
		if syncTime(env.Timestamp).After(syncTime(item.LastMessageAt)) {
			item.LastMessageAt = env.Timestamp
		}
	case line.Key == awid.LineThinking || line.Key == awid.LineStarting || line.Answers != "":
	default:
		lines := slices.DeleteFunc(slices.Clone(*item.ThreadLines), func(old awid.InboxMessage) bool { return old.ThreadLine().Key == line.Key && inOrder(old, row) <= 0 })
		if !slices.ContainsFunc(lines, func(old awid.InboxMessage) bool { return old.ThreadLine().Key == line.Key }) {
			lines = append(lines, row)
			slices.SortStableFunc(lines, inOrder)
		}
		item.ThreadLines = &lines
	}
	return env.MessageID
}

// activate makes the membership of the inactive sender active again: no row
// changes, and the same mails are then verified.
func (w *keptWorld) activate() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, mails := range w.mails {
		for i := range mails {
			mails[i].SenderMembership.State = "active"
		}
	}
	w.inactive = ""
}

// messaging is the agent's client in the seat of home, for one command.
func (w *keptWorld) messaging(home standinghome.Home) messaging {
	agent, valid := string(awid.IDCertificateKindAgent), true
	return messaging{Client: &aweb.Client{Client: w.client}, Home: home, Service: standinghome.Service{Base: "https://aweb.test"}, personCache: &personIDCache{done: true, id: w.person},
		parentStatus: &parentStatus{self: &parentSelf{who: whoAnswer{ID: w.agent, IDChainResult: awid.IDChainResult{Kind: &agent, IdentityValid: &valid, HumanID: &w.person}}, since: time.Now()}}}
}

// card is the card of the thread n, and the threads that it read, each with how
// many times.
func (w *keptWorld) card(t *testing.T, home standinghome.Home, n int) (threadCard, map[int]int) {
	t.Helper()
	w.mu.Lock()
	w.whole = nil
	w.mu.Unlock()
	card, _, err := readThreadCard(t.Context(), w.messaging(home), threadID(n))
	if err != nil {
		t.Fatal(err)
	}
	return card, w.reads(t)
}

func (w *keptWorld) reads(t *testing.T) map[int]int {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	reads := map[int]int{}
	for id, times := range w.whole {
		var n int
		if _, err := fmt.Sscanf(id, "%08d-", &n); err != nil {
			t.Fatalf("a read of %s", id)
		}
		reads[n] = times
	}
	return reads
}

// points is a list with one point that is not done.
const points = "points: One to go\n<items boxes>\n  <item>The list</item>\n</items>"

// The threads of the test: 1 is the oldest, 2 and 3 are under it, 4 is under 2,
// 5 is beside them, 6 is with another agent, and 7 is an hour newer than all.
func (w *keptWorld) seven(t *testing.T) {
	t.Helper()
	w.say(t, 1, 0, w.person, "I start.")
	w.say(t, 2, 1, w.person, "parent: "+threadID(1))
	w.say(t, 3, 2, w.person, "parent: "+threadID(1))
	w.say(t, 4, 3, w.person, "parent: "+threadID(2))
	w.say(t, 4, 4, w.person, points)
	w.say(t, 5, 5, w.person, "Another matter.")
	w.say(t, 6, 6, "did:aw:other", "parent: "+threadID(1))
	w.say(t, 7, 70, w.person, "News.")
}

// A card reads a thread whole one time, and again only when its row changed. It
// never reads a thread that the person is not in. What it says is what a card
// says that has nothing kept.
func TestACardReadsAnUnchangedThreadOneTime(t *testing.T) {
	w := newKeptWorld(t)
	w.seven(t)
	o := newCoordinatorsOrg(t, "")
	o.answer(t, "rows", []any{})
	seat := func() standinghome.Home {
		record := leadRecord()
		record["workspace"] = map[string]any{"deployment": o.folder}
		return agentSeat(t, record)
	}
	home := seat()
	same := func(when string, wantReads map[int]int) threadCard {
		t.Helper()
		card, reads := w.card(t, home, 1)
		if !maps.Equal(reads, wantReads) {
			t.Errorf("%s: the whole reads %v; want %v", when, reads, wantReads)
		}
		fresh, _ := w.card(t, seat(), 1)
		if !reflect.DeepEqual(card, fresh) {
			t.Errorf("%s: the card\n%+v\nand with nothing kept\n%+v", when, card, fresh)
		}
		return card
	}
	first := same("the first card", map[int]int{1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 7: 1})
	if len(first.Threads) != 2 || first.Threads[0].ConversationID != threadID(2) || !*first.Threads[0].Open || *first.Threads[1].Open {
		t.Fatalf("the threads under it: %+v; want 2, open by the point in 4, and 3, closed", first.Threads)
	}
	// 7 has the newest activity: a mail of a moment before it may still come.
	same("again", map[int]int{1: 1, 7: 1})

	w.say(t, 4, 71, w.person, "points: Done\n<items boxes>\n  <item done>The list</item>\n</items>")
	if card := same("a new mail in 4", map[int]int{1: 1, 4: 1, 7: 1}); *card.Threads[0].Open {
		t.Errorf("the threads after the point is done: %+v; want 2 closed", card.Threads)
	}
	// A quiet line does not move the thread's last mail.
	w.put(t, 5, madeMail{after: 80 * time.Minute, to: w.person, body: "parent: " + threadID(3), line: &awid.ThreadLine{Key: awid.LineParent, Value: awid.LineValue(threadID(3))}})
	w.say(t, 7, 90, w.person, "More news.")
	same("a quiet line in 5", map[int]int{1: 1, 4: 1, 5: 1, 7: 1})
	same("again after the line", map[int]int{1: 1, 7: 1})

	// A new thread under one that was not read again counts in it.
	w.say(t, 8, 100, w.person, "parent: "+threadID(3))
	w.say(t, 8, 101, w.person, points)
	if card := same("a new thread under 3", map[int]int{1: 1, 7: 1, 8: 1}); len(card.Threads) != 2 || !*card.Threads[1].Open {
		t.Errorf("the threads: %+v; want 3 open by the point in 8", card.Threads)
	}
}

// Whether the Task of a thread is in progress, and whether an agent for it runs,
// is in no mail. So a card reads both each time, also of a thread that it does
// not read again.
func TestACardReadsTasksAndAgentsEachTime(t *testing.T) {
	w := newKeptWorld(t)
	w.seven(t)
	w.say(t, 5, 8, w.person, "parent: "+threadID(1))
	w.say(t, 5, 9, w.person, "task: task-1")
	o := newCoordinatorsOrg(t, "")
	record := leadRecord()
	record["workspace"] = map[string]any{"deployment": o.folder}
	home := agentSeat(t, record)
	for i, state := range []string{"in_progress", "done"} {
		o.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"The count","state":"`+state+`","waitsForPerson":false,"reason":null}'`))
		dev := row("dev", []string{"working", "stopped"}[i])
		dev["forThread"] = map[string]any{"conversationId": threadID(3)}
		o.answer(t, "rows", []any{dev})
		card, reads := w.card(t, home, 1)
		open := map[string]bool{}
		for _, thread := range card.Threads {
			open[thread.ConversationID] = *thread.Open
		}
		if want := map[string]bool{threadID(2): true, threadID(3): i == 0, threadID(5): i == 0}; !maps.Equal(open, want) {
			t.Errorf("the Task is %s: the threads %v; want %v", state, open, want)
		}
		if i == 1 && !maps.Equal(reads, map[int]int{1: 1, 7: 1}) {
			t.Errorf("the whole reads %v; want none of 3 and 5", reads)
		}
	}
}

// The file holds for one build, one service, one agent and one person, for a
// day. Where it does not, and where it cannot be read whole, each thread is read.
func TestWhatIsKeptHoldsForOneReader(t *testing.T) {
	w := newKeptWorld(t)
	w.seven(t)
	w.say(t, 3, 4, w.person, "dropped: The bank said no.")
	home := agentSeat(t, leadRecord())
	card, all := w.card(t, home, 1)
	if want := map[int]int{1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 7: 1}; !maps.Equal(all, want) {
		t.Fatalf("the whole reads of the first card %v; want %v", all, want)
	}
	path := standinghome.BesidePath(home.Root, keptThreadsFile)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v, %v; want it private", info, err)
	}
	for _, word := range []string{"bank", "The list", "One to go", "Title", "I start"} {
		if strings.Contains(string(whole), word) {
			t.Errorf("the file has %q, a word of a mail: %s", word, whole)
		}
	}
	changed := func(change func(*keptThreads)) string {
		var file keptThreads
		if err := json.Unmarshal(whole, &file); err != nil || len(file.Threads) != 4 {
			t.Fatalf("what is kept: %v, %s", err, whole)
		}
		change(&file)
		data, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	each := func(change func(*keptThread)) func(*keptThreads) {
		return func(file *keptThreads) {
			for id, kept := range file.Threads {
				change(&kept)
				file.Threads[id] = kept
			}
		}
	}
	aged := func(by time.Duration) func(*keptThreads) {
		return each(func(kept *keptThread) { kept.ReadAt = kept.ReadAt.Add(-by) })
	}
	for name, c := range map[string]struct {
		file string
		want map[int]int
	}{
		"as it was":                {string(whole), map[int]int{1: 1, 7: 1}},
		"of an hour ago":           {changed(aged(time.Hour)), map[int]int{1: 1, 7: 1}},
		"of a day ago":             {changed(aged(keptThreadLife)), all},
		"of a time to come":        {changed(aged(-time.Hour)), all},
		"of another build":         {changed(func(f *keptThreads) { f.Client = "aweb of before" }), all},
		"of another service":       {changed(func(f *keptThreads) { f.Service = "https://aweb.example" }), all},
		"of another agent":         {changed(func(f *keptThreads) { f.Agent = "did:aw:other" }), all},
		"of another person":        {changed(func(f *keptThreads) { f.Person = "did:aw:other" }), all},
		"written half":             {string(whole[:len(whole)/2]), all},
		"empty":                    {"", all},
		"no JSON":                  {"no JSON", all},
		"JSON that is not a file":  {`["threads"]`, all},
		"a thread that is none":    {strings.Replace(string(whole), `"row":{`, `"row":"{`, 1), all},
		"with fewer than 0 points": {changed(each(func(kept *keptThread) { kept.Points = -1 })), all},
		"with too many points":     {changed(each(func(kept *keptThread) { kept.Points = math.MaxInt })), all},
	} {
		if err := os.WriteFile(path, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		again, reads := w.card(t, home, 1)
		if !maps.Equal(reads, c.want) || !reflect.DeepEqual(again, card) {
			t.Errorf("a file %s: the whole reads %v; want %v, and the card\n%+v\nwhich was\n%+v", name, reads, c.want, again, card)
		}
		if _, reads := w.card(t, home, 1); !maps.Equal(reads, map[int]int{1: 1, 7: 1}) {
			t.Errorf("after a file %s: the whole reads %v; want what the card before kept", name, reads)
		}
	}
}

// A receipt is the one mail that can change a count and moves no row. So it
// takes the count of its thread out of the file, and keeps out one that a
// command began to read before it, also when nobody knows whether it was sent.
func TestAReceiptTakesTheCountOut(t *testing.T) {
	w := newKeptWorld(t)
	w.seven(t)
	home := agentSeat(t, leadRecord())
	w.card(t, home, 1)
	keptNow := func() []string {
		return slices.Sorted(maps.Keys(newThreadCounts(w.messaging(home), w.person, "root", "").kept.Threads))
	}
	send := func(n int, body string, line *awid.ThreadLine) {
		t.Helper()
		if _, err := w.messaging(home).SendMessageByIdentity(t.Context(), &awid.SendMessageRequest{ConversationID: threadID(n), Body: body, ThreadLine: line}); err == nil {
			t.Fatal("the test's service took a mail")
		}
	}
	four := []string{threadID(2), threadID(3), threadID(4), threadID(5)}
	send(3, "Some words.", nil)
	if got := keptNow(); !slices.Equal(got, four) {
		t.Fatalf("kept after plain words: %v; want %v", got, four)
	}
	begun := newThreadCounts(w.messaging(home), w.person, "root", "")
	begun.read = begun.kept.Threads
	send(3, "state: read", readReceipt("state: read", threadID(0)))
	want := slices.Delete(slices.Clone(four), 1, 2)
	if got := keptNow(); !slices.Equal(got, want) {
		t.Errorf("kept after a receipt in 3: %v; want %v", got, want)
	}
	begun.save()
	if got := keptNow(); !slices.Equal(got, want) {
		t.Errorf("kept after a command that began before the receipt: %v; want %v", got, want)
	}
	if err := os.WriteFile(standinghome.BesidePath(home.Root, keptThreadsFile), []byte(`{"client":"aweb to come","threads":{"a":{}},"more":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	send(3, "state: read", readReceipt("state: read", threadID(0)))
	begun.save()
	if got := keptNow(); !slices.Equal(got, want) {
		t.Errorf("kept after a receipt over another build's file: %v; want %v", got, want)
	}
	// A home of no agent keeps nothing, and a receipt writes nothing there.
	plain := standinghome.Home{Root: filepath.Join(t.TempDir(), "home")}
	home = plain
	send(3, "state: read", readReceipt("state: read", threadID(0)))
	if _, err := os.Stat(standinghome.BesidePath(plain.Root, keptThreadsFile)); !os.IsNotExist(err) {
		t.Errorf("the file of no agent: %v; want none", err)
	}
}

// A resolve finds the threads under its thread by the same counts, and also one
// that the person is not in. An identity home that is no agent's keeps nothing.
func TestAResolveReadsAnUnchangedThreadOneTime(t *testing.T) {
	w := newKeptWorld(t)
	w.seven(t)
	home := agentSeat(t, leadRecord())
	children := func(home standinghome.Home) (string, map[int]int) {
		t.Helper()
		w.mu.Lock()
		w.whole = nil
		w.mu.Unlock()
		open, err := openChildrenOf(t.Context(), w.messaging(home), threadID(1), "", w.person, w.began)
		if err != nil {
			t.Fatal(err)
		}
		var titles []string
		for _, child := range open {
			titles = append(titles, child.Title)
		}
		return strings.Join(titles, ", "), w.reads(t)
	}
	all := map[int]int{2: 1, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1}
	plain := standinghome.Home{Root: filepath.Join(t.TempDir(), "home")}
	for _, c := range []struct {
		name string
		home standinghome.Home
		want map[int]int
	}{{"the first time", home, all}, {"again", home, map[int]int{7: 1}}, {"no agent's home", plain, all}, {"no agent's home again", plain, all}} {
		// The parent line of 6 names an agent, not the person: it is no line.
		if titles, reads := children(c.home); titles != "Title 2, Title 3" || !maps.Equal(reads, c.want) {
			t.Errorf("%s: the threads %q, the whole reads %v; want 2 and 3, and %v", c.name, titles, reads, c.want)
		}
	}
	if card, reads := w.card(t, home, 1); len(card.Threads) != 2 || !maps.Equal(reads, map[int]int{1: 1, 7: 1}) {
		t.Errorf("a card after it: %+v, the whole reads %v; want what the resolve kept", card.Threads, reads)
	}
}

// A count is kept only when nothing but a new row can change it, and when all of
// it is kept.
func TestKeepThread(t *testing.T) {
	person, agent, _, binding := stateWorld()
	item := func(change func(*mailThreadItem), more ...awid.InboxMessage) mailThreadItem {
		rows := slices.Concat(resolveRows(person, agent), []awid.InboxMessage{plainMailOf("m9", agent, person, "It is half done.")}, more)
		state := threadStateOf("thread", rows, binding)
		item := mailThreadItem{ConversationItem: awid.ConversationItem{ConversationID: "thread", Title: "The count"}, Thread: state, mail: rows,
			counted: countedThreadOf("thread", "The count", rows, state, person.stableID, agent, time.Now())}
		if change != nil {
			change(&item)
		}
		return item
	}
	for name, c := range map[string]struct {
		item mailThreadItem
		kept bool
	}{
		"points, a Task and a dropped line":  {item(nil, plainMailOf("m2", agent, person, "task: task-1"), plainMailOf("m3", agent, person, "dropped: Not needed.")), true},
		"a moved line":                       {item(nil, plainMailOf("m2", agent, person, "moved: "+threadID(1))), true},
		"a message of the person that waits": {item(nil, plainMailOf("m2", person, agent, "And the list?")), false},
		"as many points as are kept":         {item(func(i *mailThreadItem) { i.counted.points = make([]string, maxKeptPoints) }), true},
		"more points than are kept":          {item(func(i *mailThreadItem) { i.counted.points = make([]string, maxKeptPoints+1) }), false},
		"a state that cannot be told":        {item(func(i *mailThreadItem) { i.counted.unknown = "m1 cannot be checked" }), false},
		"a person who is not known":          {item(func(i *mailThreadItem) { i.counted.messageUnknown = "no person" }), false},
		"a parent line that waits":           {item(func(i *mailThreadItem) { i.Thread.ParentCheck = unavailableParent("m1") }), false},
		"a thread that was not read":         {item(func(i *mailThreadItem) { i.Thread.unread, i.counted = true, nil }), false},
		"a mail that waits for its check":    {item(func(i *mailThreadItem) { i.mail[0].VerificationStatus = awid.VerificationStale }), false},
		"a mail of a sender not active now":  {item(func(i *mailThreadItem) { i.mail[0].VerificationStatus = awid.IdentityMismatch }), false},
		"a mail that is not verified":        {item(func(i *mailThreadItem) { i.mail[0].VerificationStatus = awid.Unverified }), false},
		"a mail whose check failed":          {item(func(i *mailThreadItem) { i.mail[0].VerificationStatus = awid.Failed }), false},
		"a mail that was not decrypted":      {item(func(i *mailThreadItem) { i.mail[0].DecryptError = "no key" }), false},
	} {
		kept, ok := keepThread(c.item, time.Now())
		if ok != c.kept {
			t.Errorf("%s: kept %t; want %t (%+v)", name, ok, c.kept, c.item.counted)
		}
		if !ok {
			continue
		}
		var read keptThread
		data, err := json.Marshal(kept)
		if err != nil || json.Unmarshal(data, &read) != nil || !reflect.DeepEqual(read.counted("thread", "The count"), countedUnder(*c.item.counted)) {
			t.Errorf("%s: read again %+v; want %+v (%v)", name, read.counted("thread", "The count"), c.item.counted, err)
		}
	}
}

// Only two stable IDs that differ say that the person is not in a thread.
func TestWithoutPerson(t *testing.T) {
	is := func(id string) threadIdentity { return threadIdentity{stableID: id} }
	three := indexRow("c", is("did:aw:agent"), is("did:aw:other"))
	three.ParticipantDetails = append(three.ParticipantDetails, three.ParticipantDetails[0])
	for name, c := range map[string]struct {
		row    awid.ConversationItem
		person string
		want   bool
	}{
		"with the person":            {indexRow("c", is("did:aw:agent"), is("did:aw:person")), "did:aw:person", false},
		"with another agent":         {indexRow("c", is("did:aw:other"), is("did:aw:agent")), "did:aw:person", true},
		"a party with a key only":    {indexRow("c", is("did:aw:agent"), is("did:key:other")), "did:aw:person", false},
		"a person with a key only":   {indexRow("c", is("did:aw:agent"), is("did:aw:other")), "did:key:person", false},
		"more than two parties":      {three, "did:aw:person", false},
		"a row that names no party":  {awid.ConversationItem{ConversationType: "mail", ConversationID: "c"}, "did:aw:person", false},
		"a row without the reader":   {indexRow("c", is("did:aw:third"), is("did:aw:other")), "did:aw:person", false},
		"the person reads it itself": {indexRow("c", is("did:aw:agent"), is("did:aw:other")), "did:aw:agent", false},
	} {
		if got := withoutPerson(c.row, c.person, "did:aw:agent"); got != c.want {
			t.Errorf("%s: %t; want %t", name, got, c.want)
		}
	}
}

// setLockWaits makes each command of the test wait this long for the lock.
func setLockWaits(t *testing.T, wait time.Duration) {
	counts, receipt := countsLockWait, receiptLockWait
	countsLockWait, receiptLockWait = wait, wait
	t.Cleanup(func() { countsLockWait, receiptLockWait = counts, receipt })
}

// A lock that another command does not give back stops no command: a card says
// what it read and writes nothing, and no count of before a receipt holds, also
// when the other command writes it after the receipt.
func TestALockThatDoesNotCome(t *testing.T) {
	setLockWaits(t, 20*time.Millisecond)
	w := newKeptWorld(t)
	w.seven(t)
	home := agentSeat(t, leadRecord())
	path := standinghome.BesidePath(home.Root, keptThreadsFile)
	hold := func() (free func()) {
		t.Helper()
		lock, err := awconfig.TryLockExclusive(path + ".lock")
		if err != nil {
			t.Fatal(err)
		}
		return func() { _ = lock.Close() }
	}
	free := hold()
	first, all := w.card(t, home, 1)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a card without the lock wrote the file: %v", err)
	}
	free()
	if again, reads := w.card(t, home, 1); !maps.Equal(reads, all) || !reflect.DeepEqual(again, first) {
		t.Errorf("the next card: the whole reads %v; want %v, and the card\n%+v\nwhich was\n%+v", reads, all, again, first)
	}
	before, err := os.ReadFile(path)
	if err != nil || len(newThreadCounts(w.messaging(home), w.person, "root", "").kept.Threads) == 0 {
		t.Fatalf("a card with the lock kept nothing: %v, %s", err, before)
	}
	free = hold()
	_, _ = w.messaging(home).SendMessageByIdentity(t.Context(), &awid.SendMessageRequest{ConversationID: threadID(3), Body: "state: read", ThreadLine: readReceipt("state: read", threadID(0))})
	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	free()
	if again, reads := w.card(t, home, 1); !maps.Equal(reads, all) || !reflect.DeepEqual(again, first) {
		t.Errorf("the card after a receipt without the lock: the whole reads %v; want %v, and the card\n%+v\nwhich was\n%+v", reads, all, again, first)
	}
	long := time.Now().Add(-settledAfter - time.Minute)
	if err := os.Chtimes(standinghome.BesidePath(home.Root, keptStopFile), long, long); err != nil {
		t.Fatal(err)
	}
	if _, reads := w.card(t, home, 1); len(reads) >= len(all) {
		t.Errorf("a card long after the receipt: the whole reads %v; want fewer than %v", reads, all)
	}
}

// Commands that keep their counts at one time lose nothing of each other, nor of
// a receipt that comes between them.
func TestCountsKeptAtOneTime(t *testing.T) {
	setLockWaits(t, time.Minute)
	w := newKeptWorld(t)
	home := agentSeat(t, leadRecord())
	const commands = 12
	var all sync.WaitGroup
	for i := range commands {
		counts := newThreadCounts(w.messaging(home), w.person, "root", "")
		counts.read[threadID(i)] = keptThread{ReadAt: counts.now, Task: "task-1"}
		counts.read[threadID(commands)] = keptThread{ReadAt: counts.now}
		all.Go(counts.save)
		all.Go(func() {
			_, _ = w.messaging(home).SendMessageByIdentity(t.Context(), &awid.SendMessageRequest{ConversationID: threadID(commands + i%2), Body: "state: read", ThreadLine: readReceipt("state: read", threadID(0))})
		})
	}
	all.Wait()
	kept := newThreadCounts(w.messaging(home), w.person, "root", "").kept
	if len(kept.Threads) != commands || len(kept.Received) != 2 {
		t.Fatalf("kept %d threads and %d receipts; want %d and 2: %+v", len(kept.Threads), len(kept.Received), commands, kept)
	}
	for id, thread := range kept.Threads {
		if thread.Task != "task-1" {
			t.Errorf("%s: %+v", id, thread)
		}
	}
}
