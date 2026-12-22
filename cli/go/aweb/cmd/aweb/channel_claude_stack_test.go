//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// claudePluginEnv is the environment Claude Code gives the seat's channel
// plugin, and nothing else of this process's: the seat start's agent
// environment, the plugin's root, and what reaches this test's stack. No
// credential, and no home of the person's.
func claudePluginEnv(t *testing.T, w helperWorld, plugin string) []string {
	t.Helper()
	client, _ := w.starter.Receipt.Binding["client"].(map[string]any)
	return []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + canonicalDir(t), "TMPDIR=" + os.TempDir(),
		"SSL_CERT_FILE=" + os.Getenv("SSL_CERT_FILE"), "GODEBUG=" + os.Getenv("GODEBUG"), "HTTPS_PROXY=" + os.Getenv("HTTPS_PROXY"),
		clientZoneEnv + "=" + w.founder.stack.zoneAddress(),
		// The client here is this test binary, which keeps a home given to it only as a test's child (internal/testhome).
		"AWEB_TEST_REAL_HOME=" + os.Getenv("AWEB_TEST_REAL_HOME"),
		"AWEB_STANDING_CLIENT=" + client["path"].(string), "AWEB_STANDING_IDENTITY_HOME=" + w.seatHome(), "AWEB_DELIVERY=channel",
		"CLAUDE_PLUGIN_ROOT=" + plugin,
	}
}

// Mail to a seat on Claude reaches the running channel, signed and verified:
// the packaged plugin, started as Claude Code starts it, hands Claude the
// mail with its sender's verified metadata (adyx.25 item 2).
func TestMailToAClaudeSeatReachesItsRunningChannelVerified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newHelperWorld(t, ctx)
	if delivery, _ := w.starter.Receipt.Binding["team"].(map[string]any)["delivery"].(map[string]any); delivery["mode"] != "native-channel" {
		t.Fatalf("the starter's delivery: %v", delivery)
	}
	sender := founderSeatStart(t, ctx, w.founder, w.team, nil)("sender", "false")
	if !sender.Result.OK {
		t.Fatalf("the sender: %+v", sender)
	}

	plugin, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/plugin")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		MCPServers map[string]struct {
			Command string
			Args    []string
		} `json:"mcpServers"`
	}
	raw, err := os.ReadFile(filepath.Join(plugin, ".mcp.json"))
	if err != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatalf("the plugin's MCP manifest: %v", err)
	}
	server := manifest.MCPServers["aweb-channel-standing"]
	args := make([]string, len(server.Args))
	for i, arg := range server.Args {
		args[i] = strings.ReplaceAll(arg, "${CLAUDE_PLUGIN_ROOT}", plugin)
	}
	channel := exec.CommandContext(ctx, server.Command, args...)
	channel.Dir = canonicalDir(t)
	channel.Env = claudePluginEnv(t, w, plugin)
	stdin, err := channel.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := channel.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	channel.Stderr = &stderr
	if err := channel.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); channel.Process.Signal(os.Interrupt); channel.Wait() })

	lines := make(chan map[string]any, 64)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1<<20), 1<<20)
		for scanner.Scan() {
			var message map[string]any
			if json.Unmarshal(scanner.Bytes(), &message) != nil {
				t.Errorf("the plugin's stdout carried a line that is not MCP: %q", scanner.Text())
				continue
			}
			lines <- message
		}
	}()
	send := func(message map[string]any) {
		raw, _ := json.Marshal(message)
		if _, err := io.WriteString(stdin, string(raw)+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	next := func(what string, match func(map[string]any) bool) map[string]any {
		t.Helper()
		deadline := time.After(90 * time.Second)
		for {
			select {
			case message, open := <-lines:
				if !open {
					t.Fatalf("the plugin stopped before %s\n%s", what, stderr.String())
				}
				if match(message) {
					return message
				}
			case <-deadline:
				t.Fatalf("no %s within 90 s\n%s", what, stderr.String())
			}
		}
	}

	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "claude-code", "version": "test"},
	}})
	initialized := next("initialize answer", func(m map[string]any) bool { return m["id"] == float64(1) })
	result, _ := initialized["result"].(map[string]any)
	capabilities, _ := result["capabilities"].(map[string]any)
	if experimental, _ := capabilities["experimental"].(map[string]any); experimental["claude/channel"] == nil {
		t.Fatalf("the plugin offers no Claude channel: %v", initialized)
	}
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	body := "a signed message for a running Claude seat"
	mail := exec.CommandContext(ctx, w.starter.Receipt.Binding["client"].(map[string]any)["path"].(string),
		"--identity-home", filepath.Join(sender.Home, ".aweb-standing-seat"), "mail", "send", "--to", "starter", "--subject", "channel proof", "--body", body, "--json")
	mail.Env = append(os.Environ(), clientZoneEnv+"="+w.founder.stack.zoneAddress())
	out, err := mail.CombinedOutput()
	if err != nil {
		t.Fatalf("the sender's mail: %v\n%s", err, out)
	}
	var sent struct {
		MessageID string `json:"message_id"`
	}
	if json.Unmarshal(out, &sent) != nil || sent.MessageID == "" {
		t.Fatalf("the sender's mail answered %s", out)
	}

	notification := next("channel notification of the mail", func(m map[string]any) bool { return m["method"] == "notifications/claude/channel" })
	params, _ := notification["params"].(map[string]any)
	meta, _ := params["meta"].(map[string]any)
	if meta["type"] != "mail" || meta["message_id"] != sent.MessageID || meta["trust_status"] != "verified" || meta["verified"] != "true" {
		t.Fatalf("the mail's metadata: %v", meta)
	}
	if from, _ := meta["from"].(string); !strings.HasSuffix(from, "sender") {
		t.Fatalf("the mail is from %v, not the sender", meta["from"])
	}
	if content, _ := params["content"].(string); !strings.Contains(content, body) {
		t.Fatalf("the notification's content: %q", params["content"])
	}
}
