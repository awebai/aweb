package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// The coordinators' channel on this machine (docs/coordinators.md, version
// 1): lines in a file of the organisation's folder, which only `aweb
// coordinators` writes and reads. The file has the lines of every soul; a
// channel is those of one (coordinators_channel.go).

const (
	coordinatorsDir        = ".aweb-coordinators"
	coordinatorLinesFile   = "lines.jsonl"
	coordinatorLinesLock   = "lines.lock"
	coordinatorWarmName    = "warm"
	coordinatorCursorName  = ".aweb-coordinators-cursor"
	coordinatorsVersion    = 1
	codeCoordinatorText    = "coordinator_line_invalid"
	coordinatorPrivateDir  = 0o700
	coordinatorPrivateFile = 0o600
)

// The kinds of a line. What an agent took and what it no longer holds make
// `holds`; the other three say something to the other coordinators, and change
// nothing of who holds what. A client that does not know a kind skips its
// lines and counts them (unreadable), so a new kind needs no new version.
const (
	kindTook     = "took"
	kindDone     = "done"
	kindUpdate   = "update"
	kindDecision = "decision"
	kindQuestion = "question"
)

// coordinatorLineMax is how many characters the text of each kind has at most.
var coordinatorLineMax = map[string]int{kindTook: 200, kindDone: 200, kindUpdate: 500, kindDecision: 500, kindQuestion: 500}

// agentNameForm is the form of an agent's name (the framework's
// INSTANCE_NAME_RE), and of its soul's.
var agentNameForm = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// coordinatorLine is one line of the channel, as the file and --json hold it.
type coordinatorLine struct {
	V      int     `json:"v"`
	At     string  `json:"at"`
	Agent  string  `json:"agent"`
	Soul   string  `json:"soul"`
	Kind   string  `json:"kind"`
	Text   string  `json:"text"`
	Thread *string `json:"thread"`
	Task   *string `json:"task"`
}

// check says what is wrong with a line that a store gave, or nil: every
// field is printed or compared, so each has its form.
func (l coordinatorLine) check() error {
	at, timeErr := time.Parse(time.RFC3339, l.At)
	most, known := coordinatorLineMax[l.Kind]
	switch {
	case l.V != coordinatorsVersion:
		return fmt.Errorf("version %d", l.V)
	case timeErr != nil || at.Location() != time.UTC:
		return errors.New("its time is not UTC")
	case !agentNameForm.MatchString(l.Agent) || !agentNameForm.MatchString(l.Soul):
		return errors.New("its agent or soul is no name")
	case !known:
		return errors.New("its kind is not known")
	case l.Thread != nil && !conversationUUID.MatchString(*l.Thread):
		return errors.New("its thread is no conversation ID")
	case l.Task != nil && !taskSlug.MatchString(*l.Task):
		return errors.New("its Task is no slug")
	}
	if text, err := coordinatorText(l.Text, most); err != nil || text != l.Text {
		return errors.New("its text is not one line")
	}
	return nil
}

// coordinatorText is raw as the text of a line: one line, not empty, with no
// control character, of at most most code points.
func coordinatorText(raw string, most int) (string, error) {
	text := strings.TrimSpace(raw)
	switch {
	case text == "":
		return "", refuse(codeCoordinatorText, "the line is empty; nothing was posted")
	case !utf8.ValidString(text):
		return "", refuse(codeCoordinatorText, "the line is not UTF-8 text; nothing was posted")
	case strings.IndexFunc(text, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) >= 0:
		return "", refuse(codeCoordinatorText, "the text is one line, with no line break and no control character; nothing was posted")
	}
	if n := utf8.RuneCountInString(text); n > most {
		return "", refuse(codeCoordinatorText, "the line has %d characters; a line of its kind has at most %d; nothing was posted", n, most)
	}
	return text, nil
}

// coordinatorStore is the channel's lines. The file below is the first one;
// a service can replace it, since nothing else knows where a line is.
type coordinatorStore interface {
	// Append adds line after every line that is there, whole and kept.
	Append(line coordinatorLine) error
	// After is the lines after cursor, the oldest first. The cursor is the
	// store's own text: "" is before the first line, and one that the store
	// does not know (the channel is not the one that it was made for) reads
	// as "", with known false.
	After(cursor string) (page coordinatorPage, known bool, err error)
	// Later tells whether cursor, which the store knows, is after than.
	Later(cursor, than string) bool
	// Watch is the file that is changed by each Append, for a program that
	// looks whether there is a new line. It may not be there yet.
	Watch() string
}

type coordinatorPage struct {
	Lines []storedLine
	// Unreadable is how many lines this version cannot read; they are
	// skipped.
	Unreadable int
	// End is the cursor after everything that was read.
	End string
}

// storedLine is a line with the cursor that is after it.
type storedLine struct {
	coordinatorLine
	After string
}

// coordinatorFile is the store of one machine: JSON lines in the folder dir.
// A line is written whole under one lock and is never changed or removed. A
// cursor is the place in the file, in bytes, after a line.
type coordinatorFile struct{ dir string }

func (f coordinatorFile) path() string { return filepath.Join(f.dir, coordinatorLinesFile) }

func (f coordinatorFile) Append(line coordinatorLine) (err error) {
	data, err := json.Marshal(line)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := makeCoordinatorsDir(f.dir); err != nil {
		return err
	}
	lock, err := awconfig.LockExclusive(filepath.Join(f.dir, coordinatorLinesLock))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	file, err := os.OpenFile(f.path(), os.O_RDWR|os.O_CREATE|os.O_APPEND, coordinatorPrivateFile)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if size > 0 {
		last := make([]byte, 1)
		if _, err := file.ReadAt(last, size-1); err != nil {
			return err
		}
		// A writer that died in its write left a part of a line: it is ended
		// here, and readers skip it.
		if last[0] != '\n' {
			data = append([]byte{'\n'}, data...)
		}
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if err != nil {
		// Nobody read a part of it as a line, and this lock is held: the
		// file is put back, so that the post can be made again.
		return errors.Join(err, file.Truncate(size))
	}
	if size == 0 {
		return atomicfile.SyncDir(f.dir)
	}
	return nil
}

func (f coordinatorFile) After(cursor string) (coordinatorPage, bool, error) {
	data, err := os.ReadFile(f.path())
	if errors.Is(err, fs.ErrNotExist) {
		return coordinatorPage{}, cursor == "", nil
	}
	if err != nil {
		return coordinatorPage{}, false, err
	}
	// What follows the last line break is a line that is being written.
	data = data[:bytes.LastIndexByte(data, '\n')+1]
	start, known := 0, true
	if cursor != "" {
		start, err = strconv.Atoi(cursor)
		if known = err == nil && start > 0 && start <= len(data) && data[start-1] == '\n'; !known {
			start = 0
		}
	}
	page := coordinatorPage{}
	if len(data) > 0 {
		page.End = strconv.Itoa(len(data))
	}
	for start < len(data) {
		end := start + bytes.IndexByte(data[start:], '\n') + 1
		var line coordinatorLine
		if json.Unmarshal(data[start:end], &line) != nil || line.check() != nil {
			page.Unreadable++
		} else {
			page.Lines = append(page.Lines, storedLine{line, strconv.Itoa(end)})
		}
		start = end
	}
	return page, known, nil
}

func (f coordinatorFile) Later(cursor, than string) bool {
	at, err := strconv.Atoi(cursor)
	before, noPlace := strconv.Atoi(than)
	return err == nil && (noPlace != nil || at > before)
}

func (f coordinatorFile) Watch() string { return f.path() }

// makeCoordinatorsDir makes the channel's folder, private, in the
// organisation's folder, which is there.
func makeCoordinatorsDir(dir string) error {
	err := os.Mkdir(dir, coordinatorPrivateDir)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return atomicfile.SyncDir(filepath.Dir(dir))
}

// warmPlace is where the warm records of a soul are: <name>.json in the folder
// dir, with its lock <name>.lock.
type warmPlace struct{ dir, name string }

func (p warmPlace) file() string { return filepath.Join(p.dir, p.name+".json") }
func (p warmPlace) lock() string { return filepath.Join(p.dir, p.name+".lock") }

// warmPlaceOf is where the warm record of ch's soul in team is. `warm.json` is
// the first soul's, as it was the only one's, and each other soul has a file
// and a lock of its own, so that no start of one waits for a start of another.
// A record stays where it is when the file's list gets another order: a place
// that names the soul already is the soul's, and none takes a place that names
// another soul of the list.
func warmPlaceOf(dir, team string, ch channel) (warmPlace, error) {
	first := warmPlace{dir, coordinatorWarmName}
	if ch.soul == "" {
		return first, nil
	}
	name := lastName(ch.soul)
	if !agentNameForm.MatchString(name) {
		return warmPlace{}, fmt.Errorf("the soul %q has no name that an agent can have", ch.soul)
	}
	own := warmPlace{dir, coordinatorWarmName + "-" + name}
	named := map[warmPlace]string{}
	for _, place := range []warmPlace{first, own} {
		records, err := readWarmRecords(place)
		if err != nil {
			return warmPlace{}, err
		}
		if named[place] = records.soulOf(team); named[place] == name {
			return place, nil
		}
	}
	taken := slices.ContainsFunc(ch.souls, func(soul string) bool { return lastName(soul) == named[first] })
	if ch.soul == ch.souls[0] && !taken {
		return first, nil
	}
	return own, nil
}

// warmRecord names the agent that `warm --ensure` started for a team.
type warmRecord struct {
	Agent string `json:"agent"`
	Soul  string `json:"soul"`
	At    string `json:"at"`
}

// warmRecords is the warm record's file: one agent for each team, by the
// team's name in the organisation's file.
type warmRecords struct {
	V     int                   `json:"v"`
	Teams map[string]warmRecord `json:"teams"`
}

func readWarmRecords(place warmPlace) (warmRecords, error) {
	records := warmRecords{V: coordinatorsVersion, Teams: map[string]warmRecord{}}
	found, err := readVersionedJSON(place.file(), &records)
	if err != nil {
		return warmRecords{}, err
	}
	if found && records.V != coordinatorsVersion {
		return warmRecords{}, fmt.Errorf("%s is of version %d, which this aweb does not read", place.file(), records.V)
	}
	if records.Teams == nil {
		records.Teams = map[string]warmRecord{}
	}
	return records, nil
}

// soulOf is the last name of the soul that the record of team names, "" for
// no record.
func (r warmRecords) soulOf(team string) string { return lastName(r.Teams[team].Soul) }

func (r warmRecords) write(place warmPlace) error { return writePrivateJSON(place.file(), r) }

// coordinatorCursor is how far an agent read a channel, in the agent's own
// home: in the file .aweb-coordinators-cursor.json for its own soul's channel,
// and in one with the soul's name for another soul's (read --soul).
type coordinatorCursor struct {
	V      int    `json:"v"`
	Cursor string `json:"cursor"`
}

// coordinatorCursorFile is the file of the cursor for the channel of soul, ""
// for the agent's own.
func coordinatorCursorFile(home, soul string) string {
	name := coordinatorCursorName
	if soul != "" {
		name += "-" + lastName(soul)
	}
	return filepath.Join(home, name+".json")
}

// readCoordinatorCursor is the cursor in the file at path; read is false for
// an agent that never read that channel.
func readCoordinatorCursor(path string) (cursor string, read bool, err error) {
	var stored coordinatorCursor
	found, err := readVersionedJSON(path, &stored)
	if err != nil || !found || stored.V != coordinatorsVersion {
		return "", false, err
	}
	return stored.Cursor, true, nil
}

func writeCoordinatorCursor(path, cursor string) error {
	return writePrivateJSON(path, coordinatorCursor{V: coordinatorsVersion, Cursor: cursor})
}

// readVersionedJSON reads the JSON file at path into value, and says whether
// it is there.
func readVersionedJSON(path string, value any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, value); err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	return true, nil
}

func writePrivateJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(data, '\n'), coordinatorPrivateFile)
}
