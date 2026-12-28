package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The counts that an agent's home keeps of its threads (docs/mail-and-chat.md,
// "A thread's card"). To find the threads under a thread, a card and a resolve
// look at each thread with activity since it began. The row of a thread in the
// list says when its mail changed, but not all that the count needs, as a parent
// line without the typed field, or the person's message that is not answered. So
// a thread is read whole one time, and again when its row changed.

const (
	// keptThreadsFile is beside the agent's seat (standinghome.BesidePath): a
	// released client refuses a home that holds a name it does not know.
	keptThreadsFile = "counted-threads.json"
	// keptStopFile is beside it, empty: no count that began to be read before
	// its time holds. A `state: read` that could not write the file writes it.
	keptStopFile = "counted-threads.json.stop"
	// keptThreadLife is how long a count is kept with no new read: a sender
	// whose mail was verified, and is not any more, is seen after it.
	keptThreadLife = 24 * time.Hour
	// maxKeptPoints is more than any list of points has. A thread with more is
	// read whole each time.
	maxKeptPoints = 1000
)

// How long a command waits for the file's lock. A card and a resolve do it at
// their end, after the time that a card has to answer in (`--within`), so that
// one is short. No reader waits for a `state: read`. A test sets them.
var (
	countsLockWait  = 200 * time.Millisecond
	receiptLockWait = 5 * time.Second
)

// settledAfter is longer than any send takes. A mail has the time at which its
// send began, so one can come after a mail with a later time, and then it does
// not change the row. So a count is kept only when the thread's newest activity
// is this old. A test of threads that were just made sets it.
var settledAfter = 2 * time.Minute

// threadMark is what a thread's row says of its mail. A new mail changes it,
// but a quiet line that the service points at for no key: `starting: ` and
// `thinking: ` count for nothing, and the agent's own `state: read` takes the
// count out of the file (SendMessageByIdentity).
type threadMark struct {
	LastMessageAt  string `json:"last_message_at"`
	NewestLineAt   string `json:"newest_line_at,omitempty"`
	FirstMessageID string `json:"first_message_id,omitempty"`
	Participants   string `json:"participants,omitempty"`
}

func markOf(row awid.ConversationItem) threadMark {
	return threadMark{row.LastMessageAt, row.NewestLineAt, row.FirstMessageID, strings.Join(row.ParticipantDIDs, " ")}
}

// activity is the time of the thread's newest mail or line that the row shows,
// or zero.
func (m threadMark) activity() time.Time {
	last, line := syncTime(m.LastMessageAt), syncTime(m.NewestLineAt)
	if line.After(last) {
		return line
	}
	return last
}

// keptThread is what a card of a thread above it counts of a thread
// (countedUnder), whose mail was read whole when its row was Row. It has no word
// of that mail: Points is how many points are open, and MovedTo the thread that
// the matter moved to.
type keptThread struct {
	Row        threadMark `json:"row"`
	ReadAt     time.Time  `json:"read_at"`
	WithPerson bool       `json:"with_person,omitempty"`
	Parent     string     `json:"parent,omitempty"`
	Began      time.Time  `json:"began"`
	Resolved   bool       `json:"resolved,omitempty"`
	Archived   bool       `json:"archived,omitempty"`
	Question   string     `json:"question,omitempty"`
	Task       string     `json:"task,omitempty"`
	Points     int        `json:"points,omitempty"`
	MovedTo    string     `json:"moved_to,omitempty"`
}

func (k keptThread) counted(id, title string) *countedThread {
	return &countedThread{id: id, title: title, parent: k.Parent, began: k.Began, resolved: k.Resolved, question: k.Question, task: k.Task, points: make([]string, k.Points),
		personSide: personSide{escape: movedLine(k.MovedTo), archived: k.Archived}}
}

// sound reports whether k can be what keepThread kept. The file can be damaged.
func (k keptThread) sound() bool { return k.Points >= 0 && k.Points <= maxKeptPoints }

// movedLine is a moved line that holds, to the thread id, or none when id is "".
func movedLine(id string) threadEscape {
	if id == "" {
		return threadEscape{}
	}
	return threadEscape{Line: awid.LineMoved, Value: id, Holds: true}
}

// countedUnder is thread as a thread above it counts it: with no name of a
// point, and of its dropped and moved lines only the one that moves it. The
// thread of a card itself is read whole each time, and says them.
func countedUnder(thread countedThread) *countedThread {
	thread.began, thread.points, thread.escape = thread.began.UTC(), make([]string, len(thread.points)), movedLine(thread.movedTo())
	return &thread
}

// keepThread is what is kept of item, a thread that was read whole. ok is false
// when its count can change with no change of its row, or when what is kept would
// not give the same count again: a message of the person that waits, a state that
// cannot be told, a parent line that cannot be checked now, a mail that is not
// verified or not decrypted, as it can be so later, more than maxKeptPoints
// points, and each thing of the count that keptThread has no field for.
func keepThread(item mailThreadItem, readAt time.Time) (kept keptThread, ok bool) {
	thread := item.counted
	if item.ConversationID == "" || item.Thread.unread || item.Thread.ParentCheck != nil || thread == nil || slices.ContainsFunc(item.mail, func(mail awid.InboxMessage) bool {
		return mail.DecryptError != "" || !mail.VerificationStatus.Trusted()
	}) {
		return keptThread{}, false
	}
	thread = countedUnder(*thread)
	kept = keptThread{Row: markOf(item.ConversationItem), ReadAt: readAt, WithPerson: item.withPerson, Parent: thread.parent, Began: thread.began, Resolved: thread.resolved,
		Archived: thread.archived, Question: thread.question, Task: thread.task, Points: len(thread.points), MovedTo: thread.movedTo()}
	return kept, kept.sound() && reflect.DeepEqual(thread, kept.counted(thread.id, thread.title))
}

// keptThreads is the file. The counts of another agent, person, service or build
// of the client are not taken.
type keptThreads struct {
	Client  string                `json:"client"`
	Service string                `json:"service"`
	Agent   string                `json:"agent"`
	Person  string                `json:"person"`
	Threads map[string]keptThread `json:"threads"`
	// Received is, of each thread that the agent sent a `state: read` to, the
	// time from which a count of it has that mail.
	Received map[string]time.Time `json:"received,omitempty"`
}

// readKeptThreads is the file of the seat in home, with each count that is sound
// not too old and not stopped (keptStopFile). One that is not there, or that
// cannot be read, holds nothing.
func readKeptThreads(home string, now time.Time) keptThreads {
	var file keptThreads
	data, err := os.ReadFile(standinghome.BesidePath(home, keptThreadsFile))
	if err != nil || json.Unmarshal(data, &file) != nil {
		file = keptThreads{}
	}
	var stopped time.Time
	if stop, err := os.Stat(standinghome.BesidePath(home, keptStopFile)); err == nil {
		stopped = stop.ModTime().Add(settledAfter)
	}
	maps.DeleteFunc(file.Threads, func(_ string, kept keptThread) bool {
		age := now.Sub(kept.ReadAt)
		return age < 0 || age >= keptThreadLife || kept.ReadAt.Before(stopped) || !kept.sound()
	})
	maps.DeleteFunc(file.Received, func(_ string, at time.Time) bool { return now.Sub(at) >= keptThreadLife })
	return file
}

// changeKeptThreads writes the file again as change leaves it, and reports
// whether it did. The lock makes two commands at one time do it one after the
// other, so that neither loses what the other wrote. When wait ends before it has
// the lock, it writes nothing. A file that cannot be written is removed: what it
// holds may be wrong after the change. None of it is a fault of the command.
func changeKeptThreads(home string, wait time.Duration, change func(*keptThreads)) bool {
	path := standinghome.BesidePath(home, keptThreadsFile)
	lock, err := awconfig.TryLockExclusive(path + ".lock")
	for end := time.Now().Add(wait); errors.Is(err, awconfig.ErrLockUnavailable) && time.Now().Before(end); lock, err = awconfig.TryLockExclusive(path + ".lock") {
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		return false
	}
	defer lock.Close()
	file := readKeptThreads(home, time.Now())
	change(&file)
	data, err := json.Marshal(file)
	if err == nil {
		err = standinghome.WriteBeside(home, keptThreadsFile, data)
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err == nil
}

// takeFor makes file the one of reader: the counts of any other go, since they
// can be of other mail, or have a field that this build does not know. The times
// in Received stay.
func (file *keptThreads) takeFor(reader keptThreads) {
	if file.Client != reader.Client || file.Service != reader.Service || file.Agent != reader.Agent || file.Person != reader.Person {
		reader.Received = file.Received
		*file = reader
	}
	if file.Threads == nil {
		file.Threads = map[string]keptThread{}
	}
	if file.Received == nil {
		file.Received = map[string]time.Time{}
	}
}

// keptReader names who keeps counts, with none yet.
func keptReader(c messaging, person string) keptThreads {
	return keptThreads{Client: strings.TrimSpace(displayVersion() + " " + commit), Service: c.Service.Base, Agent: c.identity().id(), Person: person}
}

// keepsCounts reports whether a home is an agent's: only there are counts kept.
func keepsCounts(home standinghome.Home) bool {
	record, err := agentRecordOf(home)
	return err == nil && record != nil
}

// SendMessageByIdentity is the client's own, for each mail that a command sends
// into a thread. A `state: read` is the one mail that can change a count and
// that the thread's row does not show. So it takes the thread's count out of the
// file, and keeps out one that began to be read before the mail is there. That
// is written before the send: a command that ends in the middle of it leaves no
// count that lacks the mail.
//
// One that only ends the turn on a message of the person changes no count that
// is kept, as none is kept while that message waits. It is here for one that
// passes a message on (`passed: `): the message can be owed again by it, after
// "nothing is owed" was kept. No card may miss that.
//
// Where that is not written, as the lock did not come in time, it stops every
// count of before (keptStopFile), also one that another command writes later.
func (m messaging) SendMessageByIdentity(ctx context.Context, req *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
	if line := req.ThreadLine; line != nil && line.Key == awid.LineState && line.Value != nil && *line.Value == awid.LineRead && keepsCounts(m.Home) {
		if !changeKeptThreads(m.Home.Root, receiptLockWait, func(file *keptThreads) {
			file.takeFor(keptReader(m, file.Person))
			delete(file.Threads, req.ConversationID)
			file.Received[req.ConversationID] = time.Now().Add(settledAfter)
		}) {
			_ = standinghome.WriteBeside(m.Home.Root, keptStopFile, nil)
		}
	}
	return m.Client.SendMessageByIdentity(ctx, req)
}

// threadCounts counts the threads that a walk finds, for one command.
type threadCounts struct {
	c      messaging
	person string
	now    time.Time
	// home is the root of the agent's seat, or "" where nothing is kept.
	home string
	kept keptThreads
	// read are the threads that this command read whole and that can be kept,
	// and newest is the newest activity that the service listed.
	read   map[string]keptThread
	newest time.Time
	// parents are the parents as the threads' own mail says them.
	parents map[string]string
}

// newThreadCounts is for a walk around the thread root, whose parent is parent.
// Only the seat of an agent with a record keeps counts, and only where the
// person is known.
func newThreadCounts(c messaging, person, root, parent string) *threadCounts {
	t := &threadCounts{c: c, person: person, now: time.Now(), read: map[string]keptThread{}, parents: map[string]string{root: parent}, kept: keptReader(c, person)}
	if person != "" && keepsCounts(c.Home) {
		t.home = c.Home.Root
		file := readKeptThreads(t.home, t.now)
		file.takeFor(t.kept)
		t.kept = file
	}
	return t
}

// save keeps what was read, or nothing when the file's lock does not come in time.
func (t *threadCounts) save() {
	if t.home == "" || len(t.read) == 0 {
		return
	}
	changeKeptThreads(t.home, countsLockWait, func(file *keptThreads) {
		file.takeFor(keptReader(t.c, t.person))
		for id, kept := range t.read {
			if !kept.ReadAt.Before(file.Received[id]) {
				file.Threads[id] = kept
			}
		}
	})
}

// count is each thread of page with its count, in the page's order. A thread
// whose row is as it was when it was read is not read again. When ctx ends, what
// was read by then is kept.
func (t *threadCounts) count(ctx context.Context, page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
	items := make([]mailThreadItem, len(page.Conversations))
	changed := &awid.ConversationsResponse{QuietLinesExcluded: page.QuietLinesExcluded}
	var places []int
	for i, row := range page.Conversations {
		kept, found := t.kept.Threads[row.ConversationID]
		if !found || kept.Row != markOf(row) {
			changed.Conversations, places = append(changed.Conversations, row), append(places, i)
			continue
		}
		t.parents[row.ConversationID] = kept.Parent
		items[i] = mailThreadItem{ConversationItem: row, counted: kept.counted(row.ConversationID, row.Title), withPerson: kept.WithPerson,
			Thread: threadState{ParentConversationID: kept.Parent, Resolved: kept.Resolved}}
	}
	read, err := readEachThread(ctx, t.c, changed, t.parents)
	for i, item := range read.Conversations {
		// The row as the service gave it: a read changes its last mail.
		item.ConversationItem = changed.Conversations[i]
		if !item.Thread.unread {
			item.counted = countedThreadOf(item.ConversationID, item.Title, item.mail, item.Thread, t.person, t.c.identity(), t.now)
			item.withPerson = personInThread(item.mail, t.person)
		}
		if kept, ok := keepThread(item, t.now); ok && t.newest.Sub(kept.Row.activity()) >= settledAfter {
			t.read[item.ConversationID] = kept
		}
		items[places[i]] = item
	}
	if err != nil {
		return mailThreadsAnswer{}, err
	}
	return mailThreadsAnswer{Conversations: items, NextCursor: page.NextCursor}, nil
}

// noted is list, and notes the newest activity of each page: the service's own
// time is not before it.
func (t *threadCounts) noted(list func(cursor string) (*awid.ConversationsResponse, error)) func(cursor string) (*awid.ConversationsResponse, error) {
	return func(cursor string) (*awid.ConversationsResponse, error) {
		page, err := list(cursor)
		if err != nil {
			return nil, err
		}
		for _, row := range page.Conversations {
			if at := markOf(row).activity(); at.After(t.newest) {
				t.newest = at
			}
		}
		return page, nil
	}
}

// loops reports whether the thread child, right under root, is above it too:
// then it counts as a top thread (walkThreadParents). No other loop has a thread
// under root in it, since a thread has one parent.
func (t *threadCounts) loops(ctx context.Context, child, root string) bool {
	loop, _ := walkThreadParents(ctx, t.c, child, root, t.parents, parentByRow)
	return loop
}

// withoutPerson reports whether the row alone says that the person is not in the
// thread: it is between the reader and one other, and that one and the person
// both have a stable ID, which are not the same.
func withoutPerson(row awid.ConversationItem, person, self string) bool {
	const stable = "did:aw:"
	pair := nativeThreadPair(&row, row.ConversationID, self)
	other := pair[0]
	if other == self {
		other = pair[1]
	}
	return strings.HasPrefix(person, stable) && strings.HasPrefix(other, stable) && other != person && self != person
}
