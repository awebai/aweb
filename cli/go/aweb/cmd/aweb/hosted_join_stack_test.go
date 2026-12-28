package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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

// A join whose time ends before the team has let the person in says that it
// waits and how to go on, and exits 1, a step that ran and is not done (the
// first-run analysis, J30). It is no refusal, whether the time ends between
// two asks or while the service has yet to answer one.
func TestAHostedJoinWaitingForApprovalSaysSo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(w.domain, "admin")
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	noHomeSelected(t)

	waits := func(t *testing.T, silentFrom int) {
		cloud := &hostedCloud{t: t, person: selection.ID, key: record.DIDKey, team: teamID, certificateID: "c-1", name: "bob", unnamed: true, unsettled: true, silentFrom: silentFrom}
		peer := httptest.NewServer(http.HandlerFunc(cloud.serve))
		defer peer.Close()
		cloud.origin = peer.URL
		envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedJoinStackBearer", "a": peer.URL + "/api"})
		token := "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)
		join := func(flags ...string) string {
			t.Helper()
			cloud.accepts = 0
			var out, errOut bytes.Buffer
			root := newRootCommand(&out, &errOut)
			root.SetIn(strings.NewReader(token + "\n12345678\n"))
			root.SetArgs(append([]string{"team", "join", "--address", "bob@example.test", "--name", "bob", "--timeout", "3s"}, flags...))
			atTerminal(t, nil)
			err := root.ExecuteContext(ctx)
			if exit := reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, len(flags) > 0); exit != 1 {
				t.Fatalf("a join waiting for approval: exit %d, %v\n%s%s", exit, err, out.String(), errOut.String())
			}
			if cloud.accepts < 2 {
				t.Fatalf("the service was asked %d times", cloud.accepts)
			}
			return out.String()
		}
		if said := join(); said != "Your join to "+teamID+" is waiting for approval. In a minute, run the same command again, with the same invitation.\n" {
			t.Fatalf("a join waiting for approval said %q", said)
		}
		// The same join, run again as it says.
		said := join("--json")
		var answer hostedJoinOutput
		if err := json.Unmarshal([]byte(said), &answer); err != nil {
			t.Fatalf("%v: %s", err, said)
		}
		if answer.Identity.Status != "registered" || answer.Admission != (hostedJoinAdmission{Status: "pending", TeamID: teamID, CertificateID: "c-1"}) {
			t.Fatalf("a join waiting for approval answered %s", said)
		}
	}
	t.Run("the time ends between two asks", func(t *testing.T) { waits(t, 0) })
	t.Run("the time ends during an ask", func(t *testing.T) { waits(t, 2) })
}
