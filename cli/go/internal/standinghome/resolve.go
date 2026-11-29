// Package standinghome selects and classifies the clean client's identity
// home. Every command that acts as an identity resolves its home here, before
// any network use, so a frozen aw home is never used by the standing client.
package standinghome

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/internal/atomicfile"
	"github.com/awebai/aw/internal/pathpreflight"
)

const (
	// EnvVar selects a standing home when no --identity-home is given.
	EnvVar = "AWEB_STANDING_IDENTITY_HOME"
	// DefaultDirName is the standing home under the working directory.
	DefaultDirName = ".aweb-standing"
	// MarkerFile is written first in a standing home and identifies it.
	MarkerFile = "standing-home.json"
	// CreateAttemptFile binds a pending create's key and issuer for retry.
	CreateAttemptFile = "create.json"

	markerType    = "aweb-standing-home"
	markerVersion = 1
)

// entries are the only names a standing home holds. Anything else makes the
// home mixed or unrecognized.
var entries = map[string]bool{
	MarkerFile:        true,
	CreateAttemptFile: true,
	"signing.ed25519": true,
	"identity.json":   true,
	"chain.json":      true,
	"invitations":     true,
	"requests":        true,
	"received":        true,
	"issuance":        true,
	"home.lock":       true,
}

// frozenNames identify an aw home; they only refine the refusal's reason.
var frozenNames = []string{"signing.key", "identity.yaml", "workspace.yaml", "teams.yaml", "id-chain.json"}

type Source string

const (
	SourceFlag        Source = "flag"
	SourceEnvironment Source = "environment"
	SourceDefault     Source = "default"
)

type State string

const (
	// StateFresh is an absent or empty directory: only a create may use it.
	StateFresh State = "fresh"
	// StateStanding is a home this client wrote, possibly mid-create.
	StateStanding State = "standing"
)

type Home struct {
	Root   string
	Source Source
	State  State
}

type Reason string

const (
	ReasonFrozen       Reason = "frozen"
	ReasonMixed        Reason = "mixed"
	ReasonLinked       Reason = "linked"
	ReasonUnrecognized Reason = "unrecognized"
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

func (e *NotStandingError) Code() string { return "identity_home_not_standing" }

type marker struct {
	Type    string `json:"type"`
	Version int    `json:"version"`
}

// Resolve selects the home: an explicit absolute path, then EnvVar, then
// DefaultDirName under workingDir. AWEB_IDENTITY_HOME and ./.aw are never
// read. An unusable explicit or environment selection fails without falling
// back to the next selector.
func Resolve(workingDir, explicit string) (Home, error) {
	source := SourceDefault
	root := ""
	if value := strings.TrimSpace(explicit); value != "" {
		source, root = SourceFlag, value
	} else if value := strings.TrimSpace(os.Getenv(EnvVar)); value != "" {
		source, root = SourceEnvironment, value
	} else {
		dir, err := canonicalWorkingDir(workingDir)
		if err != nil {
			return Home{}, err
		}
		root = filepath.Join(dir, DefaultDirName)
	}
	if !filepath.IsAbs(root) {
		return Home{}, fmt.Errorf("%s must be an absolute path", sourceName(source))
	}
	root = filepath.Clean(root)
	if err := pathpreflight.RejectSymlinkedExistingComponents(filepath.Dir(root), sourceName(source), pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return Home{}, &NotStandingError{Root: root, Reason: ReasonLinked, Detail: err.Error()}
	}
	state, err := classify(root)
	if err != nil {
		return Home{}, err
	}
	return Home{Root: root, Source: source, State: state}, nil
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
	if link, err := findLink(root); err != nil {
		return "", err
	} else if link != "" {
		return "", &NotStandingError{Root: root, Reason: ReasonLinked, Detail: "it holds a symbolic link at " + filepath.ToSlash(link)}
	}
	frozen := frozenEntry(names)
	if !hasValidMarker(root) {
		if frozen != "" {
			return "", &NotStandingError{Root: root, Reason: ReasonFrozen, Detail: "it holds aw's " + frozen}
		}
		return "", &NotStandingError{Root: root, Reason: ReasonUnrecognized, Detail: "it has no valid standing marker"}
	}
	for _, name := range names {
		if !entries[name] {
			return "", &NotStandingError{Root: root, Reason: ReasonMixed, Detail: "it also holds " + name}
		}
	}
	return StateStanding, nil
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
	return atomicfile.Write(filepath.Join(root, MarkerFile), append(data, '\n'), 0o600)
}

func hasValidMarker(root string) bool {
	data, err := os.ReadFile(filepath.Join(root, MarkerFile))
	if err != nil {
		return false
	}
	var m marker
	if err := json.Unmarshal(data, &m); err != nil {
		return false
	}
	return m.Type == markerType && m.Version == markerVersion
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

func findLink(root string) (string, error) {
	found := ""
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			found = path
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("read identity home %s: %w", filepath.ToSlash(root), err)
	}
	return found, nil
}

func frozenEntry(names []string) string {
	for _, name := range names {
		for _, frozen := range frozenNames {
			if name == frozen {
				return name
			}
		}
	}
	return ""
}

func canonicalWorkingDir(workingDir string) (string, error) {
	dir := strings.TrimSpace(workingDir)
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
