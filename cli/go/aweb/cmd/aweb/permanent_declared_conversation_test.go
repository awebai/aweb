//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// Pass the protected fixture context only to the framework lifecycle path.
func fixtureDeclaredPairCall(ctx context.Context, binary, directory string, env []string, owner *os.File) func(*testing.T, ...string) awebRun {
	return func(t *testing.T, args ...string) awebRun {
		t.Helper()
		command := exec.CommandContext(ctx, binary, args...)
		command.Dir, command.Env = directory, env
		if args[0] == "spawn" || args[0] == "retire" {
			if owner == nil {
				t.Fatal("the disposable lifecycle command needs its protected test owner descriptor")
			}
			command.ExtraFiles = []*os.File{owner}
		}
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		code := 0
		var exit *exec.ExitError
		if err := command.Run(); errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("run the disposable packaged pair: %v", err)
		}
		return awebRun{exit: code, stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	}
}

// The enclosing disposable fixture supplies the verified physical pair, the
// committed applied definition and the protected native owner attachment.
func checkDeclaredPermanentConversation(
	t *testing.T,
	p permanentMailWorld,
	organizationDir, soul, label, declaredName string,
	cleanup, call func(*testing.T, ...string) awebRun,
) {
	t.Helper()
	type launchedRun struct {
		instance  string
		home      string
		runID     string
		grantHome string
		grant     aweb.IdentityGrantView
	}
	running := map[string]string{}
	t.Cleanup(func() {
		for instance, home := range running {
			if _, err := os.Stat(home); err == nil {
				retired := cleanup(t, "retire", instance, "--json")
				var answer struct {
					Retired    string
					RemovedDir bool
				}
				if retired.exit != 0 || json.Unmarshal(retired.stdout, &answer) != nil ||
					answer.Retired != instance || !answer.RemovedDir {
					t.Errorf("fixture cleanup could not retire %s: %s %s", instance, retired.stdout, retired.stderr)
				} else {
					t.Logf("fixture cleanup retired %s", instance)
				}
			}
		}
	})
	launch := func() launchedRun {
		t.Helper()
		var answer struct {
			OK     bool
			Result struct {
				Instance string
				Home     string
				Launched bool
			}
		}
		requireMailCLIAnswer(t, "declared framework spawn", call(t,
			"spawn", soul, "--team", label, "--permanent", declaredName, "--json"), &answer)
		result := answer.Result
		rel, err := filepath.Rel(organizationDir, result.Home)
		if !answer.OK || !result.Launched || result.Instance == "" ||
			err != nil || !filepath.IsLocal(rel) || rel == "." {
			t.Fatal("declared spawn did not launch an instance inside the disposable organization")
		}
		running[result.Instance] = result.Home
		data, err := os.ReadFile(filepath.Join(result.Home, "instance.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record struct {
			CapabilityMeta map[string]struct {
				Kind        string
				RunID       string `json:"run_id"`
				GrantID     string `json:"grant_id"`
				GrantHome   string `json:"grant_home"`
				RuntimeHome string `json:"runtime_home"`
				Binding     struct {
					TeamID string `json:"team_id"`
					DID    string `json:"did_aw"`
					Owner  string `json:"owner_did_aw"`
					Addr   string `json:"address"`
				}
			}
		}
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		meta := record.CapabilityMeta["aweb.messaging"]
		grantHome := filepath.Join(result.Home, ".aweb-permanent-grant")
		if meta.Kind != "permanent-run" || meta.RunID == "" || meta.GrantID == "" ||
			meta.RuntimeHome != result.Home || meta.GrantHome != grantHome ||
			meta.Binding.TeamID != p.w.teamID || meta.Binding.DID != p.target.StableID ||
			meta.Binding.Owner != p.ownerID || meta.Binding.Addr != p.target.Address {
			t.Fatal("framework start receipt does not bind the exact resident, owner, team and grant")
		}
		state, err := awconfig.LoadGrantHome(grantHome)
		if err != nil {
			t.Fatal(err)
		}
		if state.GrantID != meta.GrantID || state.TeamID != p.w.teamID ||
			state.Subject.DIDAW != p.target.StableID || state.Subject.Address != p.target.Address {
			t.Fatal("framework worker received a different grant, subject or team")
		}
		scopes := slices.Clone(state.Scopes)
		slices.Sort(scopes)
		if !slices.Equal(scopes, []string{"events.read", "mail.read", "mail.send"}) {
			t.Fatalf("framework worker has scopes %q", state.Scopes)
		}
		checkMailSeatFiles(t, grantHome)
		grant := p.readGrant(t, meta.GrantID)
		if grant.Status != "active" || grant.GrantDIDKey == p.target.DID || grant.GrantDIDKey == "" {
			t.Fatal("framework grant is not an active session of its own")
		}
		t.Logf("framework launch run=%s grant=%s", meta.RunID, meta.GrantID)
		return launchedRun{result.Instance, result.Home, meta.RunID, grantHome, grant}
	}
	retire := func(run launchedRun) {
		t.Helper()
		var answer struct {
			Retired        string
			RemovedDir     bool
			CapabilityMeta map[string]struct {
				Retired bool
				Reason  string
			}
		}
		requireMailCLIAnswer(t, "framework retires the exact run",
			call(t, "retire", run.instance, "--json"), &answer)
		released := p.readGrant(t, run.grant.GrantID)
		messaging := answer.CapabilityMeta["aweb.messaging"]
		if answer.Retired != run.instance || !answer.RemovedDir || !messaging.Retired ||
			released.Status != "revoked" || released.RevokedAt == "" {
			t.Fatalf("exact framework retire: named=%t removed=%t hook=%+v grant status=%q timestamp=%t",
				answer.Retired == run.instance, answer.RemovedDir, messaging, released.Status, released.RevokedAt != "")
		}
		t.Logf("framework release run=%s grant=%s confirmed revoked", run.runID, released.GrantID)
		delete(running, run.instance)
		if _, err := os.Stat(run.home); !os.IsNotExist(err) {
			t.Fatal("the stopped-period mail must be sent after the run home retires")
		}
	}
	worker := func(home string, argv ...string) awebRun {
		return call(t, append(append([]string{"--identity-home", home, "--team", p.w.teamID}, argv...), "--json")...)
	}
	inbox := func(home string) awid.InboxResponse {
		t.Helper()
		var answer awid.InboxResponse
		requireMailCLIAnswer(t, "declared worker inbox", worker(home, "mail", "inbox", "--show-all"), &answer)
		return answer
	}

	first := launch()
	cert := p.checkResident(t)
	const firstBody = "Mail after declared launch"
	sent := p.sendMail(t, firstBody)
	p.checkIncoming(t, inbox(first.grantHome), sent, firstBody)
	p.checkUnrelatedLocalMail(t, sent)

	t.Log("worker received the exact verified cross-organization message with only its scoped grant")
	const reply = "Verified reply from the declared resident"
	var answered sendAnswer
	requireMailCLIAnswer(t, "declared worker replies",
		worker(first.grantHome, "mail", "reply", sent.MessageID, "--plaintext", "--body", reply), &answered)
	var senderInbox awid.InboxResponse
	requireMailCLIAnswer(t, "cross-organization reply receipt",
		p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID, "mail", "inbox"), &senderInbox)
	answer := message(t, senderInbox, answered.MessageID)
	if answer.VerificationStatus != awid.Verified || answer.Body != reply ||
		answer.FromDID != p.target.DID || answer.FromStableID != p.target.StableID ||
		answer.FromAddress != p.target.Address || answer.ConversationID != sent.ConversationID ||
		answered.ConversationID != sent.ConversationID {
		t.Fatal("the signed reply did not preserve the address, identity and conversation")
	}

	t.Log("sender independently verified the resident's signed reply and original conversation")
	// Keep the disposable grant files for one live post-retirement refusal
	// probe. The worker home has only scoped session state.
	checkMailSeatFiles(t, first.grantHome)
	stale := filepath.Join(canonicalDir(t), "former-grant")
	if err := os.CopyFS(stale, os.DirFS(first.grantHome)); err != nil {
		t.Fatal(err)
	}
	checkMailSeatFiles(t, stale)
	retire(first)
	refused := worker(stale, "mail", "inbox", "--show-all")
	var refusal cliErrorEnvelope
	var returned awid.InboxResponse
	if refused.exit != 2 || json.Unmarshal(refused.stdout, &refusal) != nil ||
		refusal.Error.HTTPStatus != 403 || refusal.Error.Detail != "grant revoked" ||
		json.Unmarshal(refused.stdout, &returned) != nil ||
		len(returned.Messages) != 0 {
		t.Fatal("the server returned content or failed to refuse the former grant with 403")
	}

	t.Log("former grant returned 403 and no content")
	const queued = "Mail queued while the declared worker was stopped"
	later := decodeSend(t, p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID, "mail", "send",
		"--conversation-id", sent.ConversationID, "--plaintext", "--body", queued))
	second := launch()
	if second.runID == first.runID || second.grant.GrantID == first.grant.GrantID ||
		second.grant.GrantDIDKey == first.grant.GrantDIDKey || p.checkResident(t) != cert ||
		later.ConversationID != sent.ConversationID {
		t.Fatal("the second declared run reused the old grant or lost resident continuity")
	}
	p.checkIncoming(t, inbox(second.grantHome), later, queued)
	p.checkIncoming(t, inbox(second.grantHome), sent, firstBody)
	checkMailSeatFiles(t, second.grantHome)
	t.Log("second launch received stopped-period mail and original history with the same identity and a new session")
	retire(second)
	if p.senderTeam.stack.ServerURL != p.w.stack.ServerURL {
		p.checkDeliveryRoute(t, "server,peer_server,server")
	} else {
		p.checkDeliveryRoute(t, "")
	}
}
