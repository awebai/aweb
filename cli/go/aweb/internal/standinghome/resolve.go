// Package standinghome selects and classifies the clean client's identity
// home. Every command that acts as an identity resolves its home here, before
// any network use, so a frozen aw home is never used by the standing client.
package standinghome

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
)

const (
	// EnvVar selects a standing home when no --identity-home is given.
	EnvVar = "AWEB_STANDING_IDENTITY_HOME"
	// DefaultDirName is the standing home under the working directory.
	DefaultDirName = ".aweb-standing"
	// SeatDirName is the home of the agent whose directory the working
	// directory is, as `aweb spawn` makes it (the framework's aweb.messaging,
	// lib/receipt.mjs SEAT_HOME).
	SeatDirName = ".aweb-standing-seat"
	// MarkerFile is written first in a standing home and identifies it.
	MarkerFile = "standing-home.json"
	// CreateAttemptFile is aw's resumable unaddressed identity record.
	CreateAttemptFile = "unaddressed-identity-create.json"
	// SeatCreateFile is a guarded local create's retained attempt: the seat
	// binding and attempt it was made for, and the key it created.
	SeatCreateFile = "seat-create.json"
	// AdmissionsDir holds a team-key home's retained guarded admissions,
	// one per seat binding.
	AdmissionsDir = "admissions"
	// GrantFile is aw's grant.yaml (awconfig.GrantHomeStatePath): its
	// presence makes a marked home a grant seat.
	GrantFile = "grant.yaml"
	// GrantSigningKeyFile is aw's grant session key
	// (awconfig.GrantHomeSigningKeyPath).
	GrantSigningKeyFile = "grant-signing.key"

	markerType     = "aweb-standing-home"
	markerVersion  = 1
	maxMarkerBytes = 1024
)

// ActServiceFile names the service a machine asks for the acts of its owner
// (docs/machine-act.md). It is configuration, and no part of the identity:
// it is kept beside the machine's home (BesidePath). Its line in entries
// admits a home an unreleased build left it in until that is moved
// (MoveBeside), and goes with that function.
const ActServiceFile = "act-service.json"

// After checking the marker, check the files supported by the standing
// commands. Their names and formats are shared with aw.
var entries = map[string]bool{
	MarkerFile:                  true,
	CreateAttemptFile:           true,
	CreateAttemptFile + ".lock": true,
	SeatCreateFile:              true,
	MachineStatementFile:        true,
	ActServiceFile:              true,
	AdmissionsDir:               true,
	"signing.key":               true,
	"identity.yaml":             true,
	"workspace.yaml":            true,
	"teams.yaml":                true,
	"team-certs":                true,
	TeamKeysDir:                 true,
	// aw's credential update files, written by workspace connect through
	// awconfig.UpdateCredentials.
	"credential-generation.json": true,
	"credential-update.json":     true,
	"credential-update.lock":     true,
	"credential-reader.lock":     true,
	"encryption.yaml":            true,
	"encryption-keys":            true,
	"id-chain.json":              true,
	"requests":                   true,
	"invitations":                true,
	"id-issuance":                true,
	"retirements":                true,
	"controllers":                true,
	"id-create.json":             true,
	"id-create.lock":             true,
	// aw's app store, held per standing home: the resident's app approvals,
	// the installed manifests and their provenance, and each grant's app-tool
	// snapshot (docs/design/aweb-cli.md section 3.1).
	"app-approvals.json": true,
	"plugins":            true,
	"grants":             true,
	// The mark of a program's seat (program.go).
	ProgramFile: true,
}

// seatEntries are the files a grant seat holds: its grant, the session key
// the grant names, and its registry pin. A grant never carries its
// resident's key or records
// (docs/design/aweb-cli.md section 1.3, Grants and custody).
var seatEntries = map[string]bool{
	MarkerFile:          true,
	GrantFile:           true,
	GrantSigningKeyFile: true,
	GrantRegistryFile:   true,
}

// stagingName is the shared atomic writer's same-directory temporary file
// (os.CreateTemp with ".tmp.*"). A kill inside a top-level write leaves one;
// it is never read, and create removes it first (B9 §3.1).
var stagingName = regexp.MustCompile(`^\.tmp\.[0-9]+$`)

// IsStagingFile reports whether path is the shared atomic writer's staging
// file: a regular file, not a link, under its exact temporary name. A kill
// inside a write leaves one beside its target; it holds nothing a reader
// uses.
func IsStagingFile(path string) (bool, error) {
	if !stagingName.MatchString(filepath.Base(path)) {
		return false, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

type Source string

const (
	SourceFlag        Source = "flag"
	SourceEnvironment Source = "environment"
	SourceDefault     Source = "default"
	// SourceAgentDirectory is the agent that was started in the working
	// directory (SeatDirName).
	SourceAgentDirectory Source = "agent_directory"
)

type State string

const (
	// StateFresh is an absent or empty directory: only a create may use it.
	StateFresh State = "fresh"
	// StateStanding is a home this client wrote, possibly mid-create.
	StateStanding State = "standing"
	// StateGrantSeat is a home this client minted as a resident's grant: its
	// grant and session key only.
	StateGrantSeat State = "grant_seat"
)

type Home struct {
	Root   string
	Source Source
	State  State
}

type Reason string

const (
	ReasonInheritedSelector Reason = "inherited_selector"
	ReasonMixed             Reason = "mixed"
	ReasonLinked            Reason = "linked"
	ReasonUnrecognized      Reason = "unrecognized"
)

// NotStandingError refuses a selected home that this client did not write.
type NotStandingError struct {
	Root   string
	Reason Reason
	Detail string
}

func (e *NotStandingError) Error() string {
	return fmt.Sprintf("identity home %s is not a standing home (%s): %s", filepath.ToSlash(e.Root), e.Reason, e.Detail)
}

type marker struct {
	Type    string `json:"type"`
	Version int    `json:"version"`
}

// Resolve selects the home: an explicit path (explicit non-nil), then EnvVar
// when it is set, then DefaultDirName under workingDir, or, without one, the
// SeatDirName of an agent that was started there. A frozen selector
// beside the default requires an explicit standing selection. A selection
// is used byte for byte: an empty, relative or unusable selection fails
// without falling back.
func Resolve(workingDir string, explicit *string) (Home, error) {
	var source Source
	var root string
	if explicit != nil {
		source, root = SourceFlag, *explicit
	} else if value, ok := os.LookupEnv(EnvVar); ok {
		source, root = SourceEnvironment, value
	} else {
		dir, err := canonicalWorkingDir(workingDir)
		if err != nil {
			return Home{}, err
		}
		source, root = SourceDefault, filepath.Join(dir, DefaultDirName)
		if seat := filepath.Join(dir, SeatDirName); !exists(root) && exists(seat) {
			source, root = SourceAgentDirectory, seat
		}
		if err := checkDefaultSelection(dir, root); err != nil {
			return Home{}, err
		}
	}
	if strings.TrimSpace(root) == "" {
		return Home{}, fmt.Errorf("%s is empty", sourceName(source))
	}
	if !filepath.IsAbs(root) {
		return Home{}, fmt.Errorf("%s must be an absolute path", sourceName(source))
	}
	// Only trailing separators are dropped: they name no component. Any
	// other difference from the clean form (".", "..", repeated separators)
	// would be resolved lexically before its components were checked, so it
	// is refused rather than normalized.
	if trimmed := strings.TrimRight(root, string(filepath.Separator)); trimmed != "" {
		root = trimmed
	}
	if root != filepath.Clean(root) {
		return Home{}, fmt.Errorf("%s %q must be a clean path, without . or .. components", sourceName(source), root)
	}
	if err := pathpreflight.RejectSymlinkedExistingComponents(filepath.Dir(root), sourceName(source), pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return Home{}, &NotStandingError{Root: root, Reason: ReasonLinked, Detail: err.Error()}
	}
	state, err := classify(root)
	if err != nil {
		return Home{}, err
	}
	return Home{Root: root, Source: source, State: state}, nil
}

func checkDefaultSelection(workingDir, root string) error {
	if _, present := os.LookupEnv(awconfig.IdentityHomeEnv); present {
		return &NotStandingError{Root: root, Reason: ReasonInheritedSelector, Detail: awconfig.IdentityHomeEnv + " is set; select a standing home explicitly"}
	}
	_, err := os.Lstat(awconfig.WorktreeIdentityHome(workingDir))
	if err == nil {
		return &NotStandingError{Root: root, Reason: ReasonInheritedSelector, Detail: "./.aw exists; select a standing home explicitly"}
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("check for ./.aw: %w", err)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func classify(root string) (State, error) {
	info, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return StateFresh, nil
	}
	if err != nil {
		return "", fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", &NotStandingError{Root: root, Reason: ReasonLinked, Detail: "the home is a symbolic link"}
	}
	if !info.IsDir() {
		return "", fmt.Errorf("identity home %s must be a directory", filepath.ToSlash(root))
	}
	names, err := readNames(root)
	if err != nil {
		return "", err
	}
	if len(names) == 0 {
		return StateFresh, nil
	}
	if link, err := findLink(root, names); err != nil {
		return "", err
	} else if link != "" && exists(filepath.Join(root, SeatDirName)) {
		return "", &NotStandingError{Root: root, Reason: ReasonLinked, Detail: "it is the directory of an agent, whose ID is in its " + SeatDirName + "; run the command in that directory, or name that one"}
	} else if link != "" {
		return "", &NotStandingError{Root: root, Reason: ReasonLinked, Detail: "its entry " + link + " is a symbolic link"}
	}
	if !hasValidMarker(root) {
		// A kill inside the very first write, the marker's, leaves only the
		// atomic writer's staging files. That home holds nothing yet: create
		// retries in it and removes them (B9 §3.1).
		if onlyStaging, err := onlyStagingFiles(root, names); err != nil {
			return "", err
		} else if onlyStaging {
			return StateFresh, nil
		}
		return "", &NotStandingError{Root: root, Reason: ReasonUnrecognized, Detail: "it has no valid standing marker"}
	}
	allowed, state := entries, StateStanding
	for _, name := range names {
		if name == GrantFile {
			allowed, state = seatEntries, StateGrantSeat
		}
	}
	for _, name := range names {
		if allowed[name] {
			continue
		}
		staging, err := IsStagingFile(filepath.Join(root, name))
		if err != nil {
			return "", fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
		}
		if staging {
			continue
		}
		return "", &NotStandingError{Root: root, Reason: ReasonMixed, Detail: "it also holds " + name}
	}
	return state, nil
}

// WriteMarker identifies root as a standing home. A create writes it before
// any key or record.
func WriteMarker(root string) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(marker{Type: markerType, Version: markerVersion})
	if err != nil {
		return err
	}
	// The marker is the home lock's target, so it is created once and never
	// replaced. A concurrent create that already wrote a valid one converges.
	err = atomicfile.WriteExclusive(filepath.Join(root, MarkerFile), append(data, '\n'), 0o600)
	if errors.Is(err, os.ErrExist) {
		if hasValidMarker(root) {
			return nil
		}
		return fmt.Errorf("identity home %s already holds an invalid %s", filepath.ToSlash(root), MarkerFile)
	}
	return err
}

func hasValidMarker(root string) bool {
	data, err := readRecord(filepath.Join(root, MarkerFile), maxMarkerBytes)
	if err != nil {
		return false
	}
	var m marker
	if err := json.Unmarshal(data, &m); err != nil {
		return false
	}
	return m.Type == markerType && m.Version == markerVersion
}

// ReadRecord is readRecord, for a record a command keeps in the home itself.
func ReadRecord(path string, limit int64) ([]byte, error) {
	return readRecord(path, limit)
}

// readRecord reads a home record only as a regular file that is not a link,
// and checks that the file it opened is the one it inspected. A special file
// is never opened, so a FIFO cannot block the read. A record larger than limit
// is refused rather than trusted for its first bytes.
func readRecord(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.ToSlash(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, opened) {
		return nil, fmt.Errorf("%s changed while it was read", filepath.ToSlash(path))
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.ToSlash(path), limit)
	}
	return data, nil
}

func readNames(root string) ([]string, error) {
	dir, err := os.Open(root)
	if err != nil {
		return nil, fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
	}
	return names, nil
}

func onlyStagingFiles(root string, names []string) (bool, error) {
	for _, name := range names {
		staging, err := IsStagingFile(filepath.Join(root, name))
		if err != nil {
			return false, fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
		}
		if !staging {
			return false, nil
		}
	}
	return true, nil
}

// findLink checks the home's own entries, not the records inside its
// directories: those grow with every issuance, and each record reader checks
// the record it opens.
func findLink(root string, names []string) (string, error) {
	for _, name := range names {
		info, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			return "", fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return name, nil
		}
	}
	return "", nil
}

func canonicalWorkingDir(workingDir string) (string, error) {
	dir := workingDir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		dir = wd
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("canonicalize working directory: %w", err)
	}
	if evaluated, err := filepath.EvalSymlinks(abs); err == nil {
		abs = evaluated
	}
	return abs, nil
}

func sourceName(source Source) string {
	switch source {
	case SourceFlag:
		return "--identity-home"
	case SourceEnvironment:
		return EnvVar
	default:
		return "identity home"
	}
}
