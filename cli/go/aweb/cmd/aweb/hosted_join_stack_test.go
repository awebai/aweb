package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryoperations"
)

// hostedCloud is a component double for the hosted service's CLI routes:
// sign-in, person/bind, and the session's team-invitation inspect and
// accept. It admits the person with a certificate the real registry
// already holds, so the client's install runs against the real stack.
type hostedCloud struct {
	t                 *testing.T
	origin            string
	person, key, team string
	certificateID     string
	name              string
	// unnamed is an invitation that leaves the name to the person.
	unnamed bool
	// taken is a name another member of the team has.
	taken string
	// fixed is a service that takes no name but the invitation's.
	fixed   bool
	accepts int
	// unsettled is an acceptance the service has not settled yet.
	unsettled bool
	// silentFrom is the first acceptance that gets no answer while the client
	// waits for one, or 0.
	silentFrom int
	// dropped is how many acceptances lose their connection before any answer.
	dropped int
	// denied is the code of a service that lets nobody in.
	denied string
	// codes counts the emailed codes entered, and sent holds each distinct
	// acceptance.
	codes int
	sent  map[string]bool
}

func (c *hostedCloud) serve(w http.ResponseWriter, r *http.Request) {
	const session = "session_abcdefghijklmnopQRSTUV012"
	body, _ := io.ReadAll(r.Body)
	reply := func(status int, v any) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	signedIn := func() map[string]any {
		scopes := []string{"cli.person_bind", "cli.team_accept"}
		sort.Strings(scopes)
		return map[string]any{"session": map[string]any{"session_id": session, "account_id": "c520bcc9-7fdb-4407-ab8e-465cb2b07058", "scopes": scopes, "audience": c.origin,
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "idle_expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, "person": nil}
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/cli/sign-in/start":
		reply(202, map[string]any{"attempt_id": hostedIssuerAttempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "permissions": []string{"This code lets the computer that asked add your agents to your teams."}, "code_digits": 8, "issuer_domain": "aweb.ai"})
	case "GET /api/v1/cli/sign-in/attempts/" + hostedIssuerAttempt:
		// A join rerun before its code was taken asks after its attempt.
		reply(200, map[string]any{"permissions": []string{"This code lets the computer that asked add your agents to your teams."}, "state": "pending", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
	case "POST /api/v1/cli/sign-in/complete":
		var asked struct {
			Code string `json:"code"`
		}
		json.Unmarshal(body, &asked)
		c.codes++
		if asked.Code != "12345678" {
			c.t.Errorf("the code read after the invitation was %q", asked.Code)
		}
		reply(200, signedIn())
	case "GET /api/v1/cli/sessions/" + session:
		reply(200, signedIn())
	case "POST /api/v1/cli/sessions/" + session + "/person/bind":
		reply(200, map[string]any{"person": map[string]any{"did_aw": c.person, "did_key": c.key}})
	case "POST /api/v1/cli/sessions/" + session + "/team-invitations/inspect":
		hint := &c.name
		if c.unnamed {
			hint = nil
		}
		reply(200, map[string]any{"invite_id": "7d3c8a50-0000-4000-8000-000000000001", "team_id": c.team, "alias_hint": hint, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "status": "open"})
	case "POST /api/v1/cli/sessions/" + session + "/team-invitations/accept":
		c.accepts++
		var accept map[string]any
		json.Unmarshal(body, &accept)
		if c.sent == nil {
			c.sent = map[string]bool{}
		}
		c.sent[string(body)] = true
		if c.accepts <= c.dropped {
			panic(http.ErrAbortHandler)
		}
		if c.denied != "" {
			reply(403, map[string]any{"code": c.denied})
			return
		}
		if c.taken != "" && accept["name"] == c.taken {
			reply(409, map[string]any{"code": "name_taken"})
			return
		}
		if c.fixed && accept["name"] != c.name {
			reply(409, map[string]any{"code": "commitment_mismatch"})
			return
		}
		if c.silentFrom > 0 && c.accepts >= c.silentFrom {
			<-r.Context().Done()
			return
		}
		if c.unsettled {
			reply(200, map[string]any{"status": "unsettled", "invite_id": "7d3c8a50-0000-4000-8000-000000000001", "certificate_id": c.certificateID, "retry_after_seconds": 1})
			return
		}
		if accept["subject_id"] != c.person || accept["subject_did_key"] != c.key || accept["identity_scope"] != "global" || accept["name"] != c.name {
			c.t.Errorf("the acceptance names %v", accept)
		}
		if r.Header.Get(awid.HeaderIdentityID) != c.person {
			c.t.Error("the acceptance was not signed as the session's person")
		}
		reply(200, map[string]any{"status": "admitted", "invite_id": "7d3c8a50-0000-4000-8000-000000000001", "admission_id": "a1", "certificate_id": c.certificateID,
			"team_id": c.team, "server_url": c.origin + "/api", "subject_id": c.person, "subject_did_key": c.key, "identity_scope": "global", "name": c.name, "team_cert": "-", "certificate_status": "active"})
	default:
		c.t.Errorf("unexpected hosted operation %s %s", r.Method, r.URL.Path)
		w.WriteHeader(500)
	}
}

// A person whose selected custody holds a file lock while open (the
// founder's protected original) joins a hosted invitation end to end: the
// admission phase releases that custody, the sign-in and the invitation
// before the install opens the custody again, and the install reads the
// admitted certificate back active at the real registry.
func TestHostedJoinInstallsThroughTheSelectedCustodyItSignedWith(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	dir, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(w.domain, "admin")
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, teamID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}

	cloud := &hostedCloud{t: t, person: selection.ID, key: record.DIDKey, team: teamID, certificateID: cert.CertificateID, name: cert.Alias, unnamed: true, taken: "taken"}
	peer := httptest.NewServer(http.HandlerFunc(cloud.serve))
	defer peer.Close()
	cloud.origin = peer.URL
	envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedJoinStackBearer", "a": peer.URL + "/api"})
	token := "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)

	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	noHomeSelected(t)

	// A code that is not 8 digits: the join's sign-in is resumed by the same
	// join, which keeps the invitation's service, person and home, not by
	// aweb auth login (aweb-expert-reviewer's return of PR 564, item 2).
	var out, errOut bytes.Buffer
	root := newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(token + "\n1234\n"))
	root.SetArgs([]string{"team", "join", "--address", cert.Alias + "@example.test", "--name", "taken"})
	atTerminal(t, nil)
	if err := root.Execute(); err == nil ||
		err.Error() != "That is not an 8-digit code. Check the email, then run the same aweb team join command again, with the same invitation and flags." {
		t.Fatalf("a malformed code in a join: %v\n%s%s", err, out.String(), errOut.String())
	}

	// A name somebody else has is refused, and leaves the invitation open to
	// another.
	out.Reset()
	errOut.Reset()
	root = newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(token + "\n12345678\n"))
	root.SetArgs([]string{"team", "join", "--address", cert.Alias + "@example.test", "--name", "taken"})
	atTerminal(t, nil)
	// The first-run analysis, J31 and J32: said once, with the command, and
	// no code in the words.
	if err := root.Execute(); err == nil || out.String() != "You were not let in to "+teamID+".\n"+teamID+" already has a member named taken. Run the same join again with --name and another name in place of that one, and paste the same invitation.\n" || strings.Contains(errOut.String(), "already has") {
		t.Fatalf("joining under a taken name: %v\nOUT %q\nERR %q", err, out.String(), errOut.String())
	}
	// A name the invitation proposes is taken: they join again under another,
	// with the same invitation.
	cloud.unnamed, cloud.taken = false, cert.Alias
	out.Reset()
	errOut.Reset()
	root = newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(token + "\n12345678\n"))
	root.SetArgs([]string{"team", "join", "--address", cert.Alias + "@example.test"})
	if err := root.Execute(); err == nil || !strings.Contains(out.String(), "already has a member named "+cert.Alias+". Run the same join again with --name and another name") {
		t.Fatalf("an invitation under a taken name: %v\n%s%s", err, out.String(), errOut.String())
	}
	// A service that still fixes the name refuses another, which leaves the
	// invitation open to the one it gives.
	cloud.taken, cloud.fixed = "", true
	out.Reset()
	errOut.Reset()
	root = newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(token + "\n12345678\n"))
	root.SetArgs([]string{"team", "join", "--address", cert.Alias + "@example.test", "--name", "another"})
	if err := root.Execute(); err == nil || !strings.Contains(out.String(), "Run the same join again without --name") {
		t.Fatalf("another name at a service that fixes it: %v\n%s%s", err, out.String(), errOut.String())
	}
	cloud.unnamed, cloud.fixed, cloud.accepts = true, false, 0
	out.Reset()
	errOut.Reset()
	root = newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(token + "\n12345678\n"))
	// The same join as the refused one, with only the name changed, as J32
	// says, goes through.
	root.SetArgs([]string{"team", "join", "--address", cert.Alias + "@example.test", "--name", cert.Alias, "--json"})
	atTerminal(t, nil)
	if err := root.Execute(); err != nil {
		t.Fatalf("the hosted join: %v\n%s%s", err, out.String(), errOut.String())
	}
	var answer hostedJoinOutput
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil {
		t.Fatalf("the hosted join's answer: %v: %s", err, out.String())
	}
	if answer.Identity.Status != "registered" || answer.Identity.ID != selection.ID ||
		answer.Admission.Status != "already_joined" || answer.Admission.TeamID != teamID ||
		answer.Admission.CertificateID != cert.CertificateID || answer.Admission.Membership != "active" {
		t.Fatalf("the hosted join answered %+v", answer)
	}
	if cloud.accepts != 1 {
		t.Fatalf("the acceptance was sent %d times", cloud.accepts)
	}
	if strings.Contains(out.String()+errOut.String(), "aw_inv_hostedJoinStackBearer") {
		t.Fatal("the invitation's bearer was printed")
	}
}

// joinAt runs the hosted join of cloud's invitation as the person in use, for
// at most limit, with typed after the invitation. Every call is the same join.
func (c *hostedCloud) joinAt(t *testing.T, ctx context.Context, limit string) func(typed string, flags ...string) (exit int, out, errOut string) {
	t.Helper()
	peer := httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(peer.Close)
	c.origin = peer.URL
	envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedJoinStackBearer", "a": peer.URL + "/api"})
	token := "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)
	return func(typed string, flags ...string) (int, string, string) {
		t.Helper()
		c.accepts = 0
		var out, errOut bytes.Buffer
		root := newRootCommand(&out, &errOut)
		root.SetIn(strings.NewReader(token + "\n" + typed))
		root.SetArgs(append([]string{"team", "join", "--address", c.name + "@example.test", "--name", c.name, "--timeout", limit}, flags...))
		atTerminal(t, nil)
		exit := 0
		if err := root.ExecuteContext(ctx); err != nil {
			exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, slices.Contains(flags, "--json"))
		}
		return exit, out.String(), errOut.String()
	}
}

// foundedJoiner is the founder in use here and their key: a person who joins
// at a hostedCloud.
func foundedJoiner(t *testing.T, w foundedWorld) (personlocal.Selection, string) {
	t.Helper()
	selection, _ := selectedFounder(t, w)
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	noHomeSelected(t)
	return selection, record.DIDKey
}

func waitingFor(teamID string) string {
	return "Your join to " + teamID + " is waiting for approval. In a minute, run the same command again, with the same invitation.\n"
}

// checkWaits requires said, a join's --json, to be one that waits for teamID
// with certificateID.
func checkWaits(t *testing.T, said, teamID, certificateID string) {
	t.Helper()
	var answer hostedJoinOutput
	if err := json.Unmarshal([]byte(said), &answer); err != nil {
		t.Fatalf("%v: %s", err, said)
	}
	if answer.Identity.Status != "registered" || answer.Admission != (hostedJoinAdmission{Status: "pending", TeamID: teamID, CertificateID: certificateID}) {
		t.Fatalf("a join waiting for approval answered %s", said)
	}
}

// A join whose time ends before the team has let the person in says that it
// waits and how to go on, and exits 1, a step that ran and is not done (the
// first-run analysis, J30). It is no refusal, whether the time ends between
// two asks or while the service has yet to answer one.
func TestAHostedJoinWaitingForApprovalSaysSo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	person, key := foundedJoiner(t, w)
	teamID := awid.BuildTeamID(w.domain, "admin")
	waits := func(t *testing.T, silentFrom int) {
		cloud := &hostedCloud{t: t, person: person.ID, key: key, team: teamID, certificateID: "c-1", name: "bob", unnamed: true, unsettled: true, silentFrom: silentFrom}
		join := cloud.joinAt(t, ctx, "3s")
		if exit, out, errOut := join("12345678\n"); exit != 1 || out != waitingFor(teamID) || cloud.accepts < 2 {
			t.Fatalf("a join waiting for approval: exit %d after %d asks\n%s%s", exit, cloud.accepts, out, errOut)
		}
		// The same join, run again as it says.
		exit, out, errOut := join("", "--json")
		if exit != 1 || cloud.accepts < 2 {
			t.Fatalf("a join waiting for approval: exit %d after %d asks\n%s%s", exit, cloud.accepts, out, errOut)
		}
		checkWaits(t, out, teamID, "c-1")
	}
	t.Run("the time ends between two asks", func(t *testing.T) { waits(t, 0) })
	t.Run("the time ends during an ask", func(t *testing.T) { waits(t, 2) })
}

// An acceptance that gets no answer refuses nobody: the join says so once and
// asks again with the same acceptance, never at once, until the service
// answers or the time ends. An answer that says no is a refusal.
func TestAHostedJoinAsksAgainAfterNoAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	person, key := foundedJoiner(t, w)
	teamID := awid.BuildTeamID(w.domain, "admin")
	dir, err := awconfig.HumanRecordDir(person.Domain, person.ID)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, teamID)
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range []struct {
		name, limit string
		dropped     int
		denied      string
		exit        int
		says        string
	}{
		{"the service answers later", "1m", 2, "", 0, "You are in " + teamID + " as " + cert.Alias + ".\n"},
		{"the time ends first", "5s", 1000, "", 1, waitingFor(teamID)},
		{"the service then says no", "1m", 1, "invitation_expired", 2, "You were not let in to " + teamID + ".\nThis invitation is no longer open."},
	} {
		t.Run(one.name, func(t *testing.T) {
			cloud := &hostedCloud{t: t, person: person.ID, key: key, team: teamID, certificateID: cert.CertificateID, name: cert.Alias, dropped: one.dropped, denied: one.denied}
			join := cloud.joinAt(t, ctx, one.limit)
			began := time.Now()
			exit, out, errOut := join("12345678\n")
			if exit != one.exit || !strings.HasPrefix(out, one.says) || strings.Count(errOut, "No answer from "+cloud.origin+" yet. Asking again.") != 1 {
				t.Fatalf("exit %d after %d asks\nOUT %s\nERR %s", exit, cloud.accepts, out, errOut)
			}
			asks := cloud.accepts
			if len(cloud.sent) != 1 || asks < 2 || asks > one.dropped+1 || time.Since(began) < time.Duration(asks-1)*hostedJoinSilentPause {
				t.Fatalf("%d asks with %d acceptances in %s", asks, len(cloud.sent), time.Since(began))
			}
			if one.exit == 1 {
				exit, out, errOut := join("", "--json")
				if exit != 1 {
					t.Fatalf("the same join again: exit %d\n%s%s", exit, out, errOut)
				}
				checkWaits(t, out, teamID, "")
			}
		})
	}
}

// A person the service has let in, whose join's time ends in the install, was
// refused by nobody: the join waits, and run again it installs the membership
// with no other code. A refusal of the install stays one.
func TestAHostedJoinGoesOnWithItsInstall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	person, key := foundedJoiner(t, w)
	// A team of another organisation, which holds the person's certificate.
	domain, controller, teamKey := "globex."+w.person.Domain, newKey(t), newKey(t)
	registerHostedNamespace(t, w.stack, w.pin, domain, controller, w.person.NamespaceKey)
	if _, err := registryoperations.CreateTeam(ctx, w.person.Resolver, w.pin, domain, "builders", "Builders", didOf(teamKey), controller); err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(domain, "builders")
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: teamID, MemberDIDKey: key, MemberDIDAW: person.ID, Alias: "bob", IdentityScope: awid.IdentityModeGlobal})
	if err != nil {
		t.Fatal(err)
	}
	registry := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.person.Resolver)
	if err := registry.TrustRegistryOrigin(w.pin); err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterCertificate(ctx, w.pin, domain, "builders", cert, teamKey); err != nil {
		t.Fatal(err)
	}
	cloud := &hostedCloud{t: t, person: person.ID, key: key, team: teamID, certificateID: cert.CertificateID, name: "bob"}

	install := hostedJoinInstall
	t.Cleanup(func() { hostedJoinInstall = install })
	hostedJoinInstall = func(ctx context.Context, p *personSelection, encoded string, resolver awid.TXTResolver) (teamJoinOutput, error) {
		<-ctx.Done()
		return install(ctx, p, encoded, resolver)
	}
	join := cloud.joinAt(t, ctx, "3s")
	if exit, out, errOut := join("12345678\n"); exit != 1 || out != waitingFor(teamID) {
		t.Fatalf("a join whose time ended in the install: exit %d\n%s%s", exit, out, errOut)
	}
	exit, out, errOut := join("", "--json")
	if exit != 1 {
		t.Fatalf("a join whose time ended in the install: exit %d\n%s%s", exit, out, errOut)
	}
	checkWaits(t, out, teamID, cert.CertificateID)

	hostedJoinInstall = func(ctx context.Context, _ *personSelection, _ string, _ awid.TXTResolver) (teamJoinOutput, error) {
		<-ctx.Done()
		return teamJoinOutput{}, refuse("membership_not_active", "certificate is revoked")
	}
	if exit, out, errOut := join(""); exit != 2 || out != "You were not let in to "+teamID+".\ncertificate is revoked\n" {
		t.Fatalf("a refused install: exit %d\n%s%s", exit, out, errOut)
	}

	hostedJoinInstall = install
	t.Chdir(canonicalDir(t))
	if exit, out, errOut := join("", "--timeout", "1m"); exit != 0 || out != "You are in "+teamID+" as bob.\n" {
		t.Fatalf("the same join again: exit %d\n%s%s", exit, out, errOut)
	}
	if cloud.codes != 1 || len(cloud.sent) != 1 {
		t.Fatalf("%d codes and %d acceptances, want one of each", cloud.codes, len(cloud.sent))
	}
}
