package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

const maxPinStoreCASRequestBytes int64 = 40 << 20

type pinStoreCASRequest struct {
	ExpectedYAML string `json:"expected_yaml"`
	DesiredYAML  string `json:"desired_yaml"`
}

// newPinStoreCommand is the trust pin store's writer, copied from aw's
// `aw id pin-store` (cmd/aw/pinstore_cas.go). channel-core runs it to commit
// its pin store across processes.
func newPinStoreCommand() *cobra.Command {
	pinStore := &cobra.Command{
		Use:    "pin-store",
		Short:  "Manage the local identity continuity store",
		Hidden: true,
	}
	pinStore.AddCommand(newPinStoreCompareAndSetCmd())
	return pinStore
}

func newPinStoreCompareAndSetCmd() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "compare-and-set",
		Short: "Commit a pin-store snapshot if its precondition still holds",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(path) == "" {
				defaultPath, err := defaultKnownAgentsPath()
				if err != nil {
					return err
				}
				path = defaultPath
			}
			request, err := decodePinStoreCASRequest(cmd.InOrStdin())
			if err != nil {
				return usage("%v", err)
			}
			return compareAndSetPinStore(path, []byte(request.ExpectedYAML), []byte(request.DesiredYAML))
		},
	}
	cmd.Flags().StringVar(&path, "path", "", "Pin-store path (defaults to the standing client's trust store)")
	return cmd
}

func decodePinStoreCASRequest(input io.Reader) (*pinStoreCASRequest, error) {
	data, err := readAllBounded(input, maxPinStoreCASRequestBytes)
	if err != nil {
		return nil, fmt.Errorf("read pin-store compare-and-set request: %w", err)
	}
	var request pinStoreCASRequest
	if err := json.Unmarshal(data, &request); err != nil {
		return nil, fmt.Errorf("decode pin-store compare-and-set request: %w", err)
	}
	if strings.TrimSpace(request.ExpectedYAML) == "" || strings.TrimSpace(request.DesiredYAML) == "" {
		return nil, fmt.Errorf("pin-store compare-and-set requires expected_yaml and desired_yaml")
	}
	return &request, nil
}

// compareAndSetPinStore is aw's cross-process pin-store mutation protocol.
// Both snapshots are parsed before acquiring the lock; only the shared pin store
// is state whose read must be serialized with the mutation.
func compareAndSetPinStore(path string, expectedYAML, desiredYAML []byte) error {
	change, err := parsePinStoreChange(expectedYAML, desiredYAML)
	if err != nil {
		return err
	}

	lock, err := awconfig.LockExclusive(path + ".lock")
	if err != nil {
		return fmt.Errorf("lock trust pin store: %w", err)
	}
	defer func() { _ = lock.Close() }()

	current, err := awid.LoadPinStore(path)
	if err != nil {
		return err
	}
	desired, err := change.on(current)
	if err != nil {
		return err
	}
	if err := desired.Save(path); err != nil {
		return fmt.Errorf("commit trust pin store: %w", err)
	}
	return nil
}

// pinStoreChange is one writer's change of a pin store: what it read, and what
// it wants.
type pinStoreChange struct{ expected, desired *awid.PinStore }

func parsePinStoreChange(expectedYAML, desiredYAML []byte) (pinStoreChange, error) {
	expected, err := awid.ParsePinStore(expectedYAML)
	if err != nil {
		return pinStoreChange{}, fmt.Errorf("invalid pin-store precondition: %w", err)
	}
	desired, err := awid.ParsePinStore(desiredYAML)
	if err != nil {
		return pinStoreChange{}, fmt.Errorf("invalid desired pin store: %w", err)
	}
	return pinStoreChange{expected: expected, desired: desired}, nil
}

// on is the store after the change, on top of current.
func (c pinStoreChange) on(current *awid.PinStore) (*awid.PinStore, error) {
	if current.SemanticallyEqual(c.expected) {
		return c.desired, nil
	}
	// Another writer committed since this one read the store. Keep its
	// change and apply this writer's on top; refuse only when both changed
	// the same key to different values.
	merged, err := awid.MergePinStoreChanges(c.expected, c.desired, current)
	if err != nil {
		return nil, fmt.Errorf("trust pin store changed since it was read; refusing stale mutation: %w", err)
	}
	return merged, nil
}

// defaultKnownAgentsPath is the standing client's own trust store: aw's
// known_agents.yaml, at aweb's config location instead of ~/.config/aw
// (docs/design/aweb-cli.md:130: the clean client has its own config and
// trust pins).
func defaultKnownAgentsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return defaultKnownAgentsPathUnder(home)
}

func defaultKnownAgentsPathUnder(userHome string) (string, error) {
	return filepath.Join(userHome, ".config", "aweb-standing", "known_agents.yaml"), nil
}

// readAllBounded reads at most max bytes, refusing a longer input.
func readAllBounded(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("exceeds maximum size of %d bytes", max)
	}
	return data, nil
}
