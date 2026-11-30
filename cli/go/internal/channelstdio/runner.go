// Package channelstdio runs the standing client's channel on stdio: a build
// of channel-core's channel loop, embedded in aweb and run with node, as aw
// embeds and runs its wake runner (internal/wake/channel_core_runner.go).
package channelstdio

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/internal/atomicfile"
)

//go:embed channel_stdio_bundle.mjs
var bundleFS embed.FS

// Init is the run's description, passed to the entry as its argument.
type Init struct {
	IdentityHome       string `json:"identity_home"`
	AwCommand          string `json:"aw_command"`
	PinStorePath       string `json:"pin_store_path"`
	DeliveryStorePath  string `json:"delivery_store_path"`
	UndeliveredLogPath string `json:"undelivered_log_path"`
	// Team, ServiceBase and Registry are the home's verified binding: every
	// request is signed as that team and goes to that service and registry.
	Team        string `json:"team"`
	ServiceBase string `json:"service_base"`
	Registry    string `json:"registry"`
	// IdentityRegistry, TeamService and TeamRegistry are the verified fields
	// as recorded (identity.yaml registry_url, and the team membership's
	// aweb_url and registry_url; "" when none is recorded).
	IdentityRegistry string `json:"identity_registry"`
	TeamService      string `json:"team_service"`
	TeamRegistry     string `json:"team_registry"`
}

// frozenSelectors are the frozen client's environment selectors. channel-core
// reads some of them (AWID_REGISTRY_URL before the identity's registry,
// AWEB_IDENTITY_HOME, AW_BIN), so node never inherits them.
var frozenSelectors = []string{"AWEB_URL", "AWID_REGISTRY_URL", "AWEB_IDENTITY_HOME", "AW_BIN", "AW_WAKE_STATE_DIR"}

// childEnvironment is the environment node runs with: the inherited one,
// without the frozen selectors.
func childEnvironment(inherited []string) []string {
	out := make([]string, 0, len(inherited))
	for _, entry := range inherited {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(frozenSelectors, name) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// Run stages the embedded bundle in a private directory and runs it with the
// system node until the channel ends or ctx is done. Awakenings go to stdout,
// one JSON line each; diagnostics go to stderr.
func Run(ctx context.Context, init Init, stdin io.Reader, stdout, stderr io.Writer) (runErr error) {
	node, err := exec.LookPath("node")
	if err != nil {
		return errors.New("system Node executable not found in PATH")
	}
	data, err := json.Marshal(init)
	if err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "aweb-channel-stdio-")
	if err != nil {
		return fmt.Errorf("create private channel bundle directory: %w", err)
	}
	defer func() { runErr = errors.Join(runErr, os.RemoveAll(directory)) }()
	content, err := bundleFS.ReadFile("channel_stdio_bundle.mjs")
	if err != nil {
		return err
	}
	bundle := filepath.Join(directory, "channel.mjs")
	if err := atomicfile.WriteExclusive(bundle, content, 0o600); err != nil {
		return fmt.Errorf("stage private channel bundle %s: %w", bundle, err)
	}
	cmd := exec.CommandContext(ctx, node, bundle, string(data))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.Env = childEnvironment(os.Environ())
	// When the channel is stopped, node gets an interrupt and a moment to
	// close its stream before it is killed.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}
