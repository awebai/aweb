//go:build unix

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// Connections stand together as the one that stands worst, and an active one is
// on only from its active_from.
func TestConnectionsAreOnOnlyOnceAllAreInForce(t *testing.T) {
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	on, soon := hookBinding{State: "active", ActiveFrom: at(-time.Minute)}, hookBinding{State: "active", ActiveFrom: at(time.Minute)}
	for want, bindings := range map[appConnections][]hookBinding{
		connectionsNone:     nil,
		connectionsOn:       {on, on},
		connectionsStarting: {on, soon},
		connectionsOff:      {on, soon, {State: "pending"}},
	} {
		if got := connectionsOf(bindings); got != want {
			t.Fatalf("%+v: %v, want %v", bindings, got, want)
		}
	}
	for _, binding := range []hookBinding{{State: "revoked", ActiveFrom: at(-time.Minute)}, {State: "active"}} {
		if got := connectionsOf([]hookBinding{binding}); got != connectionsOff {
			t.Fatalf("%+v: %v", binding, got)
		}
	}
}

// A founder who keeps the team's key on this computer adds and updates an app
// that works together with others by one yes, which turns its connections on
// too, against the real registry and server: the server verifies the one act
// that names them all.
func TestAFounderUpdatesAnAppAndItsConnectionsByOneYes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	address := hostAddress(t)
	// A team's server record names no loopback host over https; the stack's own
	// name leads to this port too (startLoopbackProxy).
	front, appListener := bindFixtureTLS(t, "127.0.0.1", teamRegistryHost), bindFixtureTLS(t, address, address)
	recorderListener := bindFixtureTLS(t, address, address)
	internal, err := json.Marshal([]string{appListener.origin, recorderListener.origin})
	if err != nil {
		t.Fatal(err)
	}
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+front.origin, "AWEB_APP_INTERNAL_ORIGINS="+string(internal),
		"AWEB_APP_INTERNAL_CIDR="+address+"/32", "SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	backend, err := url.Parse(strings.TrimSuffix(w.stack.ServerListenerURL, "/api"))
	if err != nil {
		t.Fatal(err)
	}
	// The way to the server, on which one act can be refused, its answer lost,
	// or the route missing as at an older service.
	var mu sync.Mutex
	way, offers := "", []offeredApp{}
	goes := func(how string) { mu.Lock(); defer mu.Unlock(); way = how }
	proxy := httputil.NewSingleHostReverseProxy(backend)
	front.serve(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		how, offered := way, offers
		mu.Unlock()
		// The list of a service that offers apps by name (docs/app-installation-api.md).
		if strings.HasSuffix(r.URL.Path, "/v1/apps/offered") {
			_ = json.NewEncoder(rw).Encode(map[string]any{"apps": offered})
			return
		}
		if strings.HasSuffix(r.URL.Path, activateSetPath) && how != "" {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			plain, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Errorf("the client's body: %v", err)
				return
			}
			said, _ := io.ReadAll(plain)
			acts := bytes.Contains(said, []byte(`"act"`))
			switch {
			case how == "missing":
				http.NotFound(rw, r)
				return
			case how == "refused" && acts:
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(rw, `{"detail":"owner_required"}`)
				return
			case how == "lost" && acts:
				proxy.ServeHTTP(discardedAnswer{header: http.Header{}}, r)
				rw.WriteHeader(http.StatusBadGateway)
				return
			}
		}
		proxy.ServeHTTP(rw, r)
	}))
	app := &hookOrigin{version: 2}
	app.publish(hookedManifest(t, appListener.origin, "1.0.0"))
	appListener.serve(t, app)
	recorder := &hookOrigin{version: 2, appID: "recorder"}
	recorder.publish(bytes.ReplaceAll(hookedManifest(t, recorderListener.origin, "1.0.0"), []byte("fixture"), []byte("recorder")))
	recorderListener.serve(t, recorder)

	founder, teamID, run := w.mailing(t, ctx)
	noHomeSelected(t)
	record, err := awconfig.HumanRecordDir(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(record, teamID)
	if err != nil {
		t.Fatal(err)
	}
	grantInstallAdmin(t, w.stack.Database, teamID, cert.MemberDIDKey)

	var questions []string
	answer, atTerminal := true, true
	previous := personAt
	personAt = func(p *personSelection) {
		previous(p)
		p.Terminal = func() error {
			if atTerminal {
				return nil
			}
			return errors.New("no terminal here")
		}
		p.Confirm = func(question string) (bool, error) { questions = append(questions, question); return answer, nil }
	}
	t.Cleanup(func() { personAt = previous })
	asksFor := func(origin string, flags ...string) (teamInstallOutput, cliErrorBody, int) {
		t.Helper()
		questions = nil
		out := run(append([]string{"plugin", "install", origin, "--team", teamID}, flags...)...)
		var done teamInstallOutput
		var refused cliErrorEnvelope
		if err := errors.Join(json.Unmarshal(out.stdout, &done), json.Unmarshal(out.stdout, &refused)); err != nil {
			t.Fatalf("exit %d: %v\n%s\n%s", out.exit, err, out.stdout, out.stderr)
		}
		return done, refused.Error, out.exit
	}
	asks := func(flags ...string) (teamInstallOutput, cliErrorBody, int) {
		t.Helper()
		return asksFor(appListener.origin, flags...)
	}
	const turnsOn = "Your yes turns this on:\n  fixture receives post-command-hook (permissions: fixture:append, fixture:write)\n  fixture sends post-manifest-command-hook (reads: workspace-list, workspace-read)\n"
	const pause = "fixture's connections with other apps will pause for about a minute or two. During that time, features that need them are unavailable.\n"
	place := "fixture (" + appListener.origin + ")"

	// Added: one question names what it turns on, and the connections start.
	added, refused, exit := asks()
	if exit != 0 || added.Connections != "starting" || added.Refused != "" || added.AlreadyInstalled {
		t.Fatalf("added: exit %d %+v %+v", exit, added, refused)
	}
	if len(questions) != 1 || !strings.HasSuffix(questions[0], turnsOn+"Add "+place+" to "+teamInWords(teamID)+"? [y/N] ") {
		t.Fatalf("the question: %q", questions)
	}
	if again, _, exit := asks(); exit != 0 || !again.AlreadyInstalled || again.Connections != "starting" || again.Generation != added.Generation || len(questions) != 0 {
		t.Fatalf("asked for again: exit %d %+v, %q", exit, again, questions)
	}

	// An update says the pause last, before its question; a no changes nothing.
	app.publish(hookedManifest(t, appListener.origin, "2.0.0"))
	answer = false
	if _, refused, exit := asks(); exit == 0 || refused.Code != "install_not_confirmed" {
		t.Fatalf("a no: exit %d %+v", exit, refused)
	}
	if len(questions) != 1 || !strings.HasSuffix(questions[0], turnsOn+pause+"Update "+place+" on "+teamInWords(teamID)+"? [y/N] ") {
		t.Fatalf("the question: %q", questions)
	}
	answer = true

	// Updated, and the act refused: it says that they are off, and the same
	// command turns them on without installing again.
	goes("refused")
	off, _, exit := asks()
	if exit != 0 || off.Connections != "off" || !strings.Contains(off.Refused, "owner_required") || off.Generation <= added.Generation {
		t.Fatalf("the act refused: exit %d %+v", exit, off)
	}
	goes("")
	answer = false
	if _, refused, exit := asks(); exit == 0 || refused.Code != "connections_not_confirmed" || !strings.HasPrefix(refused.Message, "Nothing has changed.") {
		t.Fatalf("a no to turning them on: exit %d %+v", exit, refused)
	}
	answer = true
	back, _, exit := asks()
	if exit != 0 || !back.AlreadyInstalled || back.Connections != "starting" || back.Generation != off.Generation || back.InstallationID != off.InstallationID {
		t.Fatalf("turned on: exit %d %+v, was %+v", exit, back, off)
	}
	if len(questions) != 1 || !strings.HasSuffix(questions[0], turnsOn+"Turn the connections of "+place+" on for "+teamInWords(teamID)+"? [y/N] ") {
		t.Fatalf("the question: %q", questions)
	}

	// The answer to the act is lost: what the server did is read, not guessed.
	app.publish(hookedManifest(t, appListener.origin, "3.0.0"))
	goes("lost")
	lost, _, exit := asks()
	if exit != 0 || lost.Connections != "starting" || lost.Refused != "" || lost.Generation <= back.Generation {
		t.Fatalf("a lost answer: exit %d %+v", exit, lost)
	}

	// Somebody who may switched one of them off for good: the same version is
	// installed again, which says so and what it pauses, and both are on.
	revokeOne(t, ctx, founder, teamID)
	if gone, _, exit := func() (teamInstallOutput, cliErrorBody, int) {
		answer = false
		defer func() { answer = true }()
		return asks()
	}(); exit == 0 {
		t.Fatalf("a no to installing it again: %+v", gone)
	}
	if len(questions) != 1 || !strings.Contains(questions[0], "A connection of fixture was switched off. Your yes installs this version again, which turns all of them on.\n"+pause+"Turn the connections of ") {
		t.Fatalf("the question: %q", questions)
	}
	whole, _, exit := asks()
	if exit != 0 || whole.Connections != "starting" || whole.Refused != "" || whole.Generation <= lost.Generation {
		t.Fatalf("installed again: exit %d %+v, was %+v", exit, whole, lost)
	}
	lost = whole

	// The same with a new version: its update says that it brings that one back.
	revokeOne(t, ctx, founder, teamID)
	app.publish(hookedManifest(t, appListener.origin, "3.1.0"))
	next, _, exit := asks()
	if exit != 0 || next.Connections != "starting" || next.Generation <= lost.Generation || len(questions) != 1 || !strings.Contains(questions[0], "A connection of fixture was switched off. This turns it on again.\n"+pause+"Update ") {
		t.Fatalf("an update of one that was switched off: exit %d %+v, %q", exit, next, questions)
	}
	lost = next

	// What can't be turned on again isn't updated, and nobody is asked: at a
	// service without the route, and for a version that has no connections.
	app.publish(hookedManifest(t, appListener.origin, "4.0.0"))
	goes("missing")
	if _, refused, exit := asks(); exit == 0 || refused.Code != "app_update_ends_connections" || len(questions) != 0 {
		t.Fatalf("without the route: exit %d %+v, %q", exit, refused, questions)
	}
	goes("")
	app.publish(withoutHooks(t, hookedManifest(t, appListener.origin, "4.0.0")))
	if _, refused, exit := asks(); exit == 0 || refused.Code != "app_update_ends_connections" || len(questions) != 0 {
		t.Fatalf("a version that drops them: exit %d %+v, %q", exit, refused, questions)
	}

	// No flag says this yes.
	app.publish(hookedManifest(t, appListener.origin, "4.0.0"))
	atTerminal = false
	scopes := strings.Join(lost.GrantedScopes, ",")
	if _, refused, exit := asks("--grant-scope", scopes, "--human", founder.ID, "--human-domain", founder.Domain); exit == 0 || refused.Code != "confirmation_required" || strings.Contains(refused.Message, "--grant-scope") {
		t.Fatalf("no terminal: exit %d %+v", exit, refused)
	}
	atTerminal = true
	app.publish(hookedManifest(t, appListener.origin, "3.1.0"))
	if still, _, exit := asks(); exit != 0 || !still.AlreadyInstalled || still.Generation != lost.Generation {
		t.Fatalf("after the refusals: exit %d %+v, was %+v", exit, still, lost)
	}

	// The service names another app that records each use of this one. While the
	// team doesn't have that one, or has it off, this one's own connections are
	// not enough: it says so before the yes and after, with the other's command.
	mu.Lock()
	offers = []offeredApp{
		{AppID: "fixture", Name: "Secrets", Origin: appListener.origin, RecordsIn: "recorder"},
		{AppID: "recorder", Name: "Logs", Origin: recorderListener.origin},
	}
	mu.Unlock()
	other := "\n  " + shellCommand("aweb", "plugin", "install", recorderListener.origin, "--team", teamID) + "\n"
	app.publish(hookedManifest(t, appListener.origin, "5.0.0"))
	alone, _, exit := asks()
	if exit != 0 || alone.Connections != "off" || alone.Refused != "" {
		t.Fatalf("without the app that records: exit %d %+v", exit, alone)
	}
	if len(questions) != 1 || !strings.Contains(questions[0], teamInWords(teamID)+" doesn't have Logs, which records the use of Secrets.") || !strings.Contains(questions[0], other+"Update ") || strings.Contains(questions[0], "will pause") {
		t.Fatalf("the question: %q", questions)
	}
	goes("refused")
	if there, _, exit := asksFor(recorderListener.origin); exit != 0 || there.Connections != "off" {
		t.Fatalf("the app that records, its act refused: exit %d %+v", exit, there)
	}
	goes("")
	app.publish(hookedManifest(t, appListener.origin, "6.0.0"))
	if beside, _, exit := asks(); exit != 0 || beside.Connections != "off" || !strings.Contains(questions[0], "Recording in admin's Logs is off.") || !strings.Contains(questions[0], other+"Update ") {
		t.Fatalf("the app that records is off: exit %d %+v, %q", exit, beside, questions)
	}
	if there, _, exit := asksFor(recorderListener.origin); exit != 0 || there.Connections != "starting" || !there.AlreadyInstalled || !strings.Contains(questions[0], "Turn recording back on for ") {
		t.Fatalf("the app that records, turned on: exit %d %+v, %q", exit, there, questions)
	}
	if both, _, exit := asks(); exit != 0 || both.Connections != "starting" || len(questions) != 0 {
		t.Fatalf("both: exit %d %+v, %q", exit, both, questions)
	}
	app.publish(hookedManifest(t, appListener.origin, "7.0.0"))
	if _, _, exit := asks(); exit != 0 || !strings.Contains(questions[0], "\nRecording in admin's Logs will pause for about a minute or two. During that time, no agent in admin can use Secrets.\nUpdate ") {
		t.Fatalf("an update with both there: exit %d, %q", exit, questions)
	}
}

// revokeOne ends one of the connections of fixture that are on, as the team's
// owner does with aweb hooks revoke.
func revokeOne(t *testing.T, ctx context.Context, founder personlocal.Selection, team string) {
	t.Helper()
	person := &personSelection{ID: founder.ID, Domain: founder.Domain}
	personAt(person)
	s, err := openTeamSession(ctx, person, team)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	listed, err := listHookBindings(ctx, s.m.Client, team, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(listed.Bindings, func(b hookBinding) bool { return b.State == "active" })
	if i < 0 {
		t.Fatalf("no connection is on: %+v", listed.Bindings)
	}
	binding := listed.Bindings[i]
	audience, err := ownerActAudience(s.m.Service.Base)
	if err != nil {
		t.Fatal(err)
	}
	s.close()
	key, err := findOwnTeamKey(ctx, person, team)
	if err != nil || key == nil {
		t.Fatalf("the founder's team key: %v", err)
	}
	controller, release, err := key.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	subject, err := hookBindingRowSubject(binding)
	if err != nil {
		t.Fatal(err)
	}
	act, err := newOwnerAct("hook-binding.revoke", team, audience, controller.key, subject, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signing, signature, err := awid.SignOwnerAct(controller.key, act)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if err := s.open(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.m.Client.Post(ctx, "/v1/apps/hook-bindings/"+binding.BindingID+"/revoke", map[string]string{"act": base64.StdEncoding.EncodeToString(signing), "signature": signature}, nil); err != nil {
		t.Fatalf("switch one off: %v", err)
	}
}

// discardedAnswer takes an answer that never reaches the client.
type discardedAnswer struct{ header http.Header }

func (d discardedAnswer) Header() http.Header         { return d.header }
func (d discardedAnswer) Write(b []byte) (int, error) { return len(b), nil }
func (d discardedAnswer) WriteHeader(int)             {}
