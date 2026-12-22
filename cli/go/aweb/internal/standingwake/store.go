// Package standingwake selects, checks and initializes the clean client's
// wake broker store. The frozen aw broker's store is never read or written:
// a standing store is a directory that holds this package's marker, published
// whole by a no-replace rename, and nothing else is accepted. The selection
// order, the refusal codes and the publication rule are the wake_store rules
// of docs/vectors/standing-wake-delta-v1.json.
package standingwake

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// EnvVar selects the store when no --state-dir is given.
	EnvVar = "AWEB_STANDING_WAKE_STATE_DIR"
	// MarkerFile identifies a standing store. It is written in the stage
	// before the stage is published.
	MarkerFile = "standing-wake-store.json"

	// CodeNotStanding refuses a selection that is not a standing store.
	CodeNotStanding = "wake_store_not_standing"
	// CodeInitUnsupported refuses to initialize where no no-replace rename
	// exists.
	CodeInitUnsupported = "wake_store_init_unsupported"

	markerType     = "aweb-standing-wake-store"
	markerVersion  = 1
	maxMarkerBytes = 1024
	stageInfix     = ".standing-init-"
)

// defaultRel is the fixed default under the user's home. It is never derived
// from the executable's name, so a clean client renamed aw still never
// selects the frozen broker's store.
var defaultRel = filepath.Join(".config", "aweb-standing", "wake")

// frozenRel is the frozen aw broker's default store. It is refused even
// before the frozen client first creates it.
var frozenRel = filepath.Join(".config", "aw", "wake")

// stagePattern matches a stage name regardless of case, so a case-insensitive
// volume cannot reach a stage through another spelling.
var stagePattern = regexp.MustCompile(`(?i)^\..+` + regexp.QuoteMeta(stageInfix) + `[0-9a-f]{16}$`)

// Refusal is a typed refusal of a store selection or initialization.
type Refusal struct {
	Code   string
	Path   string
	Detail string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("%s: %s: %s", r.Code, filepath.ToSlash(r.Path), r.Detail)
}

type marker struct {
	Type             string `json:"type"`
	Version          int    `json:"version"`
	PermanentHistory bool   `json:"permanent_history,omitempty"`
}

// Test hooks: afterStage runs after the stage directory is created, and
// beforePublish runs after its marker is written, before the rename.
var (
	afterStage    func(stage string)
	beforePublish func(stage, dest string)
)

// Select returns the store path: the flag when it is non-empty, then EnvVar
// when it is set, then the fixed default under userHome. AW_WAKE_STATE_DIR
// and the frozen default are never selected. A selection must be an absolute
// clean path, and is refused when it resolves to the frozen default or to a
// stage, whether or not it exists.
func Select(flag, userHome string) (string, error) {
	path, source := flag, "--state-dir"
	if path == "" {
		if value, ok := os.LookupEnv(EnvVar); ok {
			path, source = value, EnvVar
		} else {
			path, source = filepath.Join(userHome, defaultRel), "the default store"
		}
	}
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%s is empty", source)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s must be an absolute path", source)
	}
	if trimmed := strings.TrimRight(path, string(filepath.Separator)); trimmed != "" {
		path = trimmed
	}
	if path != filepath.Clean(path) {
		return "", fmt.Errorf("%s %q must be a clean path, without . or .. components", source, path)
	}
	if strings.TrimSpace(path) != path {
		return "", fmt.Errorf("%s %q has leading or trailing space", source, path)
	}
	resolved, err := resolveExisting(path)
	if err != nil {
		return "", err
	}
	frozen, err := namesSameEntry(path, filepath.Join(userHome, frozenRel))
	if err != nil {
		return "", err
	}
	if frozen {
		return "", &Refusal{Code: CodeNotStanding, Path: path, Detail: "it names the frozen aw broker's store"}
	}
	if isStageName(filepath.Base(resolved)) {
		return "", &Refusal{Code: CodeNotStanding, Path: path, Detail: "it names an initialization stage, which is never a store"}
	}
	return path, nil
}

// Open checks an existing store. A missing store is reported, not created.
// An existing directory without a valid marker is refused, never blessed.
func Open(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, &Refusal{Code: CodeNotStanding, Path: path, Detail: "it is not a directory"}
	}
	if !hasValidMarker(path) {
		return false, &Refusal{Code: CodeNotStanding, Path: path, Detail: "it holds no standing store marker"}
	}
	return true, nil
}

// Initialize opens the store, or publishes a fresh one. Only wake register
// calls it. The store is built in this attempt's own private stage beside
// the destination and published by a no-replace rename, so the destination
// never appears without its marker. A failed or losing attempt removes only
// its own stage, then checks the destination again. A stage left by a
// stopped attempt is inert: never read, published or removed here.
func Initialize(path string) error {
	return initialize(path, nil)
}

// InitializeFixture provisions an unpublished disposable store and publishes
// it with its initial history. A fixture cannot initialize an existing store.
func InitializeFixture(path string, prepare func(string) error) error {
	if prepare == nil {
		return errors.New("the disposable wake store needs initialization data")
	}
	return initialize(path, prepare)
}

func initialize(path string, prepare func(string) error) error {
	if exists, err := Open(path); err != nil || exists {
		if err == nil && prepare != nil {
			return fmt.Errorf("the disposable wake store already exists: %s", path)
		}
		return err
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	stage := filepath.Join(parent, stageName(filepath.Base(path)))
	if err := os.Mkdir(stage, 0o700); err != nil {
		return err
	}
	if hook := afterStage; hook != nil {
		hook(stage)
	}
	if err := writeMarker(stage, prepare != nil); err != nil {
		_ = os.RemoveAll(stage)
		return err
	}
	if prepare != nil {
		if err := prepare(stage); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
	}
	if hook := beforePublish; hook != nil {
		hook(stage, path)
	}
	err := noReplaceRename(stage, path)
	if err == nil {
		return syncDir(parent)
	}
	_ = os.RemoveAll(stage)
	if errors.Is(err, errNoReplaceUnsupported) {
		return &Refusal{Code: CodeInitUnsupported, Path: path, Detail: "this platform or filesystem has no no-replace rename"}
	}
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	if prepare != nil {
		return fmt.Errorf("the disposable wake store already exists: %s", path)
	}
	// Another register published first, or something else appeared.
	exists, openErr := Open(path)
	if openErr != nil {
		return openErr
	}
	if !exists {
		return fmt.Errorf("store %s vanished after a refused publication", filepath.ToSlash(path))
	}
	return nil
}

func stageName(leaf string) string {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		panic(err)
	}
	return "." + leaf + stageInfix + hex.EncodeToString(random[:])
}

func isStageName(name string) bool {
	return stagePattern.MatchString(name)
}

// resolveExisting follows symlinks in the longest existing prefix of path and
// appends the rest, so a selection naming a store that does not exist yet
// still compares by what it would name.
func resolveExisting(path string) (string, error) {
	existing, rest := path, ""
	for {
		resolved, err := filepath.EvalSymlinks(existing)
		if err == nil {
			return filepath.Join(resolved, rest), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return path, nil
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
}

// namesSameEntry reports whether path names target's entry, whether or not
// either exists yet. Existing ancestors are compared by filesystem identity,
// so a symlinked or case-variant spelling of an existing directory matches,
// and the missing rest is compared without regard to case, which a
// case-insensitive volume ignores. On a case-sensitive volume this refuses a
// case variant too: a refusal, never a store shared with the frozen broker.
func namesSameEntry(path, target string) (bool, error) {
	existing, rest, err := splitExisting(path)
	if err != nil {
		return false, err
	}
	existingInfo, err := os.Stat(existing)
	if err != nil {
		return false, err
	}
	for ancestor, suffix := target, ""; ; {
		info, err := os.Stat(ancestor)
		if err == nil && os.SameFile(existingInfo, info) && strings.EqualFold(rest, suffix) {
			return true, nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return false, nil
		}
		suffix = filepath.Join(filepath.Base(ancestor), suffix)
		ancestor = parent
	}
}

// splitExisting returns the longest existing prefix of path and the rest.
func splitExisting(path string) (string, string, error) {
	existing, rest := path, ""
	for {
		_, err := os.Lstat(existing)
		if err == nil {
			return existing, rest, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", "", err
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return existing, rest, nil
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
}

// stateDirs and stateFiles are the store entries the shared wake operations
// read and write. Fence refuses a store where any of them is a link, so a
// marked root cannot route the standing client's state into another store.
var (
	stateDirs  = []string{"registry.d", "instances.d", "delivered"}
	stateFiles = []string{"daemon.lock", "daemon.lock.pid", "status.json", "control.sock"}
)

// deliveryLockName is the lock the delivery worker's writer (channel-core
// DeliveryStore.save, through proper-lockfile) holds on a delivered IDs file:
// an empty directory named for the file, whose name is the SHA-256 hex the
// wake runner gives a binding. It stays while a save runs, and after a killed
// save until a later save reclaims it as stale.
var deliveryLockName = regexp.MustCompile(`^[0-9a-f]{64}\.json\.lock$`)

// afterStateDirRead runs once Fence has listed a state directory, and
// afterDeliveryLockCheck once a delivery lock has been checked as a
// directory; a test sets them to change the store there.
var (
	afterStateDirRead      func(dir string)
	afterDeliveryLockCheck func(lock string)
)

// Fence checks the state entries under a standing store before the shared
// wake operations use it: each state directory, when present, is a real
// directory holding only regular files, besides delivered/'s empty delivery
// locks, each state file, when present, is not a symbolic link, and no state
// file is hard-linked from anywhere else. An entry removed while it is
// inspected is gone, not refused: the writer releases its lock and renames
// its staged file at any time. socketPath is the control socket the store
// will use, which may live outside the store when its path is shortened.
func Fence(path, socketPath string) error {
	for _, name := range stateDirs {
		dir := filepath.Join(path, name)
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return &Refusal{Code: CodeNotStanding, Path: path, Detail: name + " is a link or not a directory"}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if afterStateDirRead != nil {
			afterStateDirRead(dir)
		}
		for _, entry := range entries {
			if name == "delivered" && entry.Type().IsDir() && deliveryLockName.MatchString(entry.Name()) {
				if err := fenceDeliveryLock(path, filepath.Join(name, entry.Name())); err != nil {
					return err
				}
				continue
			}
			if !entry.Type().IsRegular() {
				return &Refusal{Code: CodeNotStanding, Path: path, Detail: filepath.Join(name, entry.Name()) + " is not a regular file"}
			}
			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if err := refuseShared(path, filepath.Join(dir, entry.Name()), info); err != nil {
				return err
			}
		}
	}
	paths := []string{socketPath}
	for _, name := range stateFiles {
		paths = append(paths, filepath.Join(path, name))
	}
	for _, p := range paths {
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return &Refusal{Code: CodeNotStanding, Path: path, Detail: p + " is a link"}
		}
		if !info.IsDir() {
			if err := refuseShared(path, p, info); err != nil {
				return err
			}
		}
	}
	return nil
}

// errLockReplaced is a delivery lock that is no longer the directory the
// fence checked: a link or another kind of file took its place.
var errLockReplaced = errors.New("delivery lock replaced")

// fenceDeliveryLock checks the delivery lock at the store-relative rel as it
// is now, not as it was listed, as readRecord checks a home record
// (standinghome/resolve.go): a real directory, not a link, opened without
// following a link where the platform can, the directory opened the one
// checked, and empty as read through that handle. A lock released meanwhile
// is gone, not refused.
func fenceDeliveryLock(store, rel string) error {
	lock := filepath.Join(store, rel)
	refuse := func(detail string) error {
		return &Refusal{Code: CodeNotStanding, Path: store, Detail: rel + " " + detail}
	}
	checked, err := os.Lstat(lock)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !checked.IsDir() {
		return refuse("is a link or not a directory")
	}
	if afterDeliveryLockCheck != nil {
		afterDeliveryLockCheck(lock)
	}
	f, err := openLockDir(lock)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if errors.Is(err, errLockReplaced) {
		return refuse("was replaced while it was inspected")
	}
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(checked, opened) {
		return refuse("was replaced while it was inspected")
	}
	held, err := f.ReadDir(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(held) != 0 {
		return refuse("is a delivery lock that is not empty")
	}
	return nil
}

// refuseShared refuses a state file that more than one directory entry
// names: a hard link can share it with another store, which reading it
// would cross. info is entry's Lstat result.
func refuseShared(store, entry string, info fs.FileInfo) error {
	links, err := linkCount(entry, info)
	if err != nil {
		return err
	}
	if links > 1 {
		return &Refusal{Code: CodeNotStanding, Path: store, Detail: fmt.Sprintf("%s is shared with %d other directory entries", entry, links-1)}
	}
	return nil
}

func writeMarker(dir string, permanentHistory bool) error {
	data, err := json.Marshal(marker{Type: markerType, Version: markerVersion, PermanentHistory: permanentHistory})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, MarkerFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

// PermanentHistoryRequired identifies a disposable tagged store even if its
// entire history directory is missing. It carries no lifecycle outcome.
func PermanentHistoryRequired(dir string) (bool, error) {
	path := filepath.Join(dir, MarkerFile)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxMarkerBytes {
		return false, fmt.Errorf("the wake store has an invalid standing marker")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var members map[string]json.RawMessage
	if len(data) > maxMarkerBytes || json.Unmarshal(data, &members) != nil || members == nil {
		return false, fmt.Errorf("the wake store has an invalid standing marker")
	}
	for key := range members {
		if !strings.EqualFold(key, "permanent_history") {
			continue
		}
		expected, err := json.Marshal(marker{Type: markerType, Version: markerVersion, PermanentHistory: true})
		if err != nil || !bytes.Equal(data, expected) {
			return false, fmt.Errorf("the tagged wake store marker is not canonical")
		}
		return true, nil
	}
	return false, nil
}

func hasValidMarker(dir string) bool {
	path := filepath.Join(dir, MarkerFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxMarkerBytes {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMarkerBytes+1))
	if err != nil || len(data) > maxMarkerBytes {
		return false
	}
	var m marker
	if err := json.Unmarshal(data, &m); err != nil {
		return false
	}
	return m.Type == markerType && m.Version == markerVersion
}
