package main

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// On the real service, a founder in two connected teams: each team's stream
// brings a thread, and its line names the same team, the one the thread was
// started in, or null when the founder is not in that one. A send that names
// its team goes into a thread of that team and into one of none, and is
// refused in another team's.
func TestMailSyncNamesTheTeamOfAThread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSyncAgentWorld(t, ctx)
	admin := awid.BuildTeamID(w.world.domain, "admin")
	main := w.connectedMain(t, ctx)
	asIn := func(team string) []string { return append([]string{"--team", team}, w.asFounder[2:]...) }

	// Another team's agent, whose team the founder is not in.
	stack := w.world.stack
	stack.RegistryURL = w.world.pin
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	other := &teamWorld{stack: stack, registry: registry, domain: w.world.person.Domain, team: "other", teamID: awid.BuildTeamID(w.world.person.Domain, "other"), teamKey: newKey(t), namespaceKey: w.world.person.NamespaceKey}
	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, other.domain, other.team, "Other", didOf(other.teamKey), other.namespaceKey); err != nil {
		t.Fatal(err)
	}
	zed, _, _ := registeredMemberAt(t, ctx, other, "zed", "agent", nil, "")
	if opened := w.run(append([]string{"inbound-mode", "open"}, w.asFounder...)...); opened.exit != 0 {
		t.Fatalf("open the founder's inbound mode: %s%s", opened.stdout, opened.stderr)
	}

	inAdmin := w.agent("send", "--to-did", w.founderID, "--subject", "In admin", "--body", "b").thread(t).ConversationID
	ofNone := w.run("--identity-home", zed.Root, "mail", "send", "--to-address", w.world.domain+"/founder", "--subject", "Of none", "--plaintext", "--body", "b").thread(t).ConversationID

	streams := map[string]*syncRun{}
	for _, team := range []string{admin, main} {
		streams[team] = startMailSync(t, asIn(team)...)
		named := map[string]any{}
		for _, line := range streams[team].until("synced line", lineIs("synced")) {
			if thread, _ := line["thread"].(map[string]any); line["type"] == "thread" {
				value, has := thread["team_id"]
				named[fmt.Sprint(thread["conversation_id"])] = fmt.Sprint(value, has)
			}
		}
		if named[inAdmin] != fmt.Sprint(admin, true) || named[ofNone] != fmt.Sprint(nil, true) {
			t.Fatalf("the stream of %s names %v; want %s in %s, and null for %s", team, named, inAdmin, admin, ofNone)
		}
	}

	say := func(team, id, thread, named string) map[string]any {
		t.Helper()
		streams[team].write(fmt.Sprintf(`{"op":"send","id":%q,"conversation_id":%q,"team_id":%q,"body":"And now?"}`, id, thread, named))
		lines := streams[team].until("answer to "+id, func(line map[string]any) bool { return line["id"] == id })
		return lines[len(lines)-1]
	}
	if got := say(admin, "own", inAdmin, admin); got["type"] != "sent" {
		t.Errorf("a send into the team's own thread: %v", got)
	}
	if got := say(main, "none", ofNone, main); got["type"] != "sent" {
		t.Errorf("a send into a thread of no team: %v", got)
	}
	if got := say(main, "other", inAdmin, main); got["type"] != "error" || got["code"] != syncNotSent || got["reason"] != "thread_in_other_team" {
		t.Errorf("a send into another team's thread: %v", got)
	}
	if got := say(main, "route", inAdmin, admin); got["type"] != "error" || got["code"] != syncBadLine {
		t.Errorf("a send for another team than the process's: %v", got)
	}
}

// connectedMain serves the founder's team main and connects them, as mailing
// does for admin.
func (w syncAgentWorld) connectedMain(t *testing.T, ctx context.Context) string {
	t.Helper()
	resolver, base, teamID := w.world.stack.TXTResolver(), w.world.stack.ServerURL, awid.BuildTeamID(w.world.domain, "main")
	founder, _ := selectedFounder(t, w.world)
	authority := founderTeamAuthority(w.world.home, resolver)
	if _, err := registerTeamWithService(ctx, teamID, base, resolver, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := setTeamServer(ctx, "main", w.world.domain, base, resolver, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), base, teamID, resolver); err != nil {
		t.Fatal(err)
	}
	return teamID
}
