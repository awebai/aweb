package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// handoffApp stands at an app's two origins for the handoff wire
// (docs/handoff-wire.md): it admits a start at the app origin only when its
// team-auth v2 signature verifies for the holder's key over exactly that
// request, with the holder's certificate and standing, and hands the result
// at the human origin to the key the start named, for the code and verifier
// of that handoff. The wire's server is the app library's; this proves what
// the client sends.
type handoffApp struct {
	appOrigin, humanOrigin, teamID string
	// requester is whose team-auth a start must carry; purpose and scope are
	// the start it admits, and answer is the result it hands over.
	requester *awid.TeamCertificate
	// chain is the X-AWID-ID-Chain a start must carry, and none when empty:
	// an agent asking for its human sends its chain, a holder for itself none.
	chain   string
	purpose string
	scope   map[string]any
	answer  map[string]any

	mu       sync.Mutex
	starts   []map[string]any
	refusal  string
	redirect string
	key      string
	verifier string
}

// handoffTestCode is a handoff code: 32 bytes in unpadded base64url.
var handoffTestCode = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func (a *handoffApp) refuse(w http.ResponseWriter, status int, code string) {
	a.refusal = code
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"detail":"` + code + `"}`))
}

// ServeHTTP is the app origin's POST /handoffs.
func (a *handoffApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodPost || r.URL.Path != "/handoffs" {
		http.NotFound(w, r)
		return
	}
	authorization := strings.Fields(r.Header.Get("Authorization"))
	payload, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-AWEB-Signed-Payload"))
	if err != nil || len(authorization) != 3 || authorization[0] != "DIDKey" || authorization[1] != a.requester.MemberDIDKey {
		a.refuse(w, http.StatusUnauthorized, "team_auth_invalid")
		return
	}
	public, err := awid.ExtractPublicKey(authorization[1])
	signature, sigErr := base64.RawStdEncoding.DecodeString(authorization[2])
	if err != nil || sigErr != nil || !ed25519.Verify(public, payload, signature) {
		a.refuse(w, http.StatusUnauthorized, "team_auth_invalid")
		return
	}
	var signed map[string]any
	digest := sha256.Sum256(body)
	standing, _ := func() ([]any, bool) {
		_ = json.Unmarshal(payload, &signed)
		list, ok := signed["standing"].([]any)
		return list, ok
	}()
	certificate, err := awid.DecodeTeamCertificateHeader(r.Header.Get("X-AWID-Team-Certificate"))
	if signed["aud"] != a.appOrigin || signed["method"] != "POST" || signed["path"] != "/handoffs" || signed["team_id"] != a.teamID ||
		signed["body_sha256"] != hex.EncodeToString(digest[:]) || len(standing) == 0 ||
		err != nil || certificate.CertificateID != a.requester.CertificateID || r.Header.Get("X-AWEB-DID-AW") != a.requester.MemberDIDAW {
		a.refuse(w, http.StatusForbidden, "team_auth_invalid")
		return
	}
	if r.Header.Get("X-AWID-ID-Chain") != a.chain {
		a.refuse(w, http.StatusForbidden, "requester_chain_invalid")
		return
	}
	var start map[string]any
	if json.Unmarshal(body, &start) != nil || start["purpose"] != a.purpose || start["return"] != "loopback" || !reflect.DeepEqual(start["scope"], a.scope) {
		a.refuse(w, http.StatusUnprocessableEntity, "handoff_scope_invalid")
		return
	}
	a.starts = append(a.starts, start)
	a.redirect, _ = start["redirect_uri"].(string)
	a.key, _ = start["client_key"].(string)
	a.verifier, _ = start["verifier_sha256"].(string)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"handoff_id": "h1", "expires_at": time.Now().Add(30 * time.Second).UTC().Format(time.RFC3339)})
}

// result is the human origin's POST /handoffs/h1/result.
func (a *handoffApp) result(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var sent struct{ Code, Verifier string }
	_ = json.Unmarshal(body, &sent)
	verifier := sha256.Sum256([]byte(sent.Verifier))
	payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Console-Signed-Payload"))
	signature, _ := base64.RawStdEncoding.DecodeString(r.Header.Get("X-Console-Signature"))
	public, err := awid.ExtractPublicKey(a.key)
	if r.Method != http.MethodPost || err != nil || r.Header.Get("X-Console-Key") != a.key || !ed25519.Verify(public, payload, signature) ||
		sent.Code != handoffTestCode || hex.EncodeToString(verifier[:]) != a.verifier || r.Header.Get("Authorization") != "" {
		a.refuse(w, http.StatusForbidden, "handoff_result_refused")
		return
	}
	_ = json.NewEncoder(w).Encode(a.answer)
}

// browserReturns is the browser's return to the client's loopback listener,
// once the page of the handoff the client opened has registered the passkey.
func (a *handoffApp) browserReturns(t *testing.T, page string) error {
	a.mu.Lock()
	redirect := a.redirect
	a.mu.Unlock()
	if page != a.humanOrigin+"/handoff/h1" {
		t.Errorf("the client opened %s", page)
	}
	go func() {
		resp, err := http.Get(redirect + "?handoff_id=h1&code=" + handoffTestCode)
		if err != nil {
			t.Errorf("the browser's return: %v", err)
			return
		}
		_ = resp.Body.Close()
	}()
	return nil
}

// roleHolderWorld is an owner-act world whose app declares holder roles, with a
// person who is a member of the team on this machine, connected to its
// service as `aweb team` leaves them, and selected as at their terminal; the
// app's two origins are app, and the browser's return is app's.
type roleHolderWorld struct {
	*ownerActWorld
	humanOrigin    string
	human          *http.ServeMux
	installationID string
	person         personWorld
	principal      string
	cert           *awid.TeamCertificate
	app            *handoffApp
}

func newRoleHolderWorld(t *testing.T, ctx context.Context, manifest func(origin, humanOrigin string) []byte) *roleHolderWorld {
	t.Helper()

	t.Setenv("HOME", canonicalDir(t))
	humanListener := bindFixtureTLS(t, "127.0.0.1", "localhost")
	w := newOwnerActWorld(t, ctx, 3, false, func(origin string) []byte { return manifest(origin, humanListener.origin) })
	resolver := w.stack.TXTResolver()
	previousTeam, previousIdentity := teamServiceResolver, identityPinResolver
	teamServiceResolver, identityPinResolver = resolver, resolver
	t.Cleanup(func() { teamServiceResolver, identityPinResolver = previousTeam, previousIdentity })

	var installed pluginInstallOutput
	if err := json.Unmarshal(w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t).stdout, &installed); err != nil || installed.Provenance == nil {
		t.Fatalf("install answered %v", err)
	}
	installationID := installed.Provenance.RegisteredInstallationID

	// The person is a member of the team on this machine, connected to its
	// service, as `aweb team` leaves them.
	record := awid.NewTeamServerRecord(w.teamID, didOf(w.teamKey), w.stack.ServerURL, time.Now().UTC())
	recordSignature, err := awid.SignTeamServerRecord(w.teamKey, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.registry.PublishTeamServerRecord(ctx, w.stack.RegistryURL, w.domain, w.team, record, recordSignature); err != nil {
		t.Fatalf("publish the team's server record: %v", err)
	}
	person := registeredPerson(t, ctx, w.stack, w.stack.RegistryURL, w.domain, w.namespaceKey)
	principal := person.Person.StableID
	cert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: w.teamID, MemberDIDKey: person.Person.DIDKey, MemberDIDAW: principal, Alias: "person", IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert, w.teamKey); err != nil {
		t.Fatalf("register the person's certificate: %v", err)
	}
	at := func() *personSelection {
		return &personSelection{
			ID: principal, Domain: person.Domain, Keychain: person.Keychain, Show: &bytes.Buffer{},
			Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
			Terminal: func() error { return nil },
		}
	}
	if _, err := executePersonInstallCert(ctx, at(), w.domain, w.team, cert.CertificateID, w.stack.RegistryURL, false, resolver); err != nil {
		t.Fatalf("install the person's certificate: %v", err)
	}
	if _, err := executePersonConnect(ctx, at(), w.stack.ServerURL, w.teamID, resolver); err != nil {
		t.Fatalf("connect the person: %v", err)
	}
	previousPerson := personAt
	personAt = func(p *personSelection) {
		p.Keychain, p.Terminal = person.Keychain, func() error { return nil }
		p.Prompt = func(string) ([]byte, error) { return []byte(personPassphrase), nil }
	}
	t.Cleanup(func() { personAt = previousPerson })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")

	app := &handoffApp{appOrigin: w.appOrigin, humanOrigin: humanListener.origin, teamID: w.teamID, requester: cert}
	w.app.handle(app)
	human := http.NewServeMux()
	human.HandleFunc("/handoffs/h1/result", app.result)
	humanListener.serve(t, human)
	previousBrowser := openBrowser
	openBrowser = func(page string) error { return app.browserReturns(t, page) }
	t.Cleanup(func() { openBrowser = previousBrowser })
	return &roleHolderWorld{ownerActWorld: w, humanOrigin: humanListener.origin, human: human, installationID: installationID,
		person: person, principal: principal, cert: cert, app: app}
}

// A person registers a passkey for an app role with aweb alone and the team
// owner designates them with the export, on the real registry and server:
// the person's membership, standing and the installation are the stack's,
// and the app's two origins receive what the handoff wire and the owner-act
// delivery route verify.
func TestAPersonRegistersAPasskeyAndTheOwnerDesignatesThem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newRoleHolderWorld(t, ctx, func(origin, humanOrigin string) []byte { return holderManifest(t, origin, humanOrigin) })
	app, principal, person, installationID, cert := w.app, w.principal, w.person, w.installationID, w.cert
	credential := testHolderExport().Credential
	credential.RPID = "localhost"
	app.purpose = "credential"
	app.scope = map[string]any{"installation_id": installationID, "role": "fixture.owner", "principal": principal}
	app.answer = map[string]any{"purpose": "credential", "credential": map[string]any{"credential_id": credential.CredentialID, "public_key": credential.PublicKey, "rp_id": "localhost"}}
	// The app is the team's installation: no home's copy of it is read, the
	// one that installed it included.
	if err := os.RemoveAll(pluginStoreDir(w.owner.Root)); err != nil {
		t.Fatal(err)
	}
	receiver := &ownerActReceiver{
		teamID: w.teamID, teamKeyDID: didOf(w.teamKey), audience: w.humanOrigin,
		nonces: map[string]bool{}, applied: map[string]bool{},
	}
	w.human.Handle(ownerActDeliveryPath, receiver)

	register := func(args ...string) (commandRun, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(append([]string{"app", "credential", "register"}, args...),
			"--team", w.teamID, "--human", principal, "--human-domain", person.Domain, "--json"), &stdout, &stderr)
		var refused struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}, refused.Error.Code
	}

	// Nothing is started for a request the client refuses itself.
	for _, refusal := range []struct {
		code string
		args []string
	}{
		{"app_installation_inactive", []string{"absent", "--role", "fixture.owner"}},
		{"role_not_declared", []string{"fixture", "--role", "fixture.none"}},
	} {
		if out, code := register(refusal.args...); out.exit == 0 || (code != refusal.code && !strings.Contains(string(out.stdout), refusal.code)) {
			t.Fatalf("register %v: exit %d code %q, want %s\nstdout: %s\nstderr: %s", refusal.args, out.exit, code, refusal.code, out.stdout, out.stderr)
		}
	}
	if len(app.starts) != 0 {
		t.Fatalf("%d handoffs were started for requests the client refuses", len(app.starts))
	}

	// The person registers: the export names the holding, the credential the
	// browser registered, and the person's certificate and chain.
	path := filepath.Join(t.TempDir(), "export.json")
	out, _ := register("fixture", "--role", "fixture.owner", "--out", path)
	if out.exit != 0 {
		t.Fatalf("register: exit %d (the app refused %q)\nstdout: %s\nstderr: %s", out.exit, app.refusal, out.stdout, out.stderr)
	}
	digest, err := credential.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	next := "aweb app role designate fixture --role fixture.owner --principal " + principal + " --credential " + path + " --notice-contact CONTACT\n"
	if !strings.HasSuffix(string(out.stderr), next) {
		t.Fatalf("register does not end with the owner's next command:\n%s", out.stderr)
	}
	for _, shown := range []string{"start a credential handoff at ", w.humanOrigin + "/handoff/h1", "Passkey registered for fixture.owner at " + w.humanOrigin, awid.CredentialFingerprint(digest)} {
		if !strings.Contains(string(out.stderr), shown) {
			t.Fatalf("register's words lack %q:\n%s", shown, out.stderr)
		}
	}
	export, err := readHolderExport(path)
	if err != nil {
		t.Fatal(err)
	}
	header, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := export.bindsTo(holderBinding{"fixture", w.humanOrigin, installationID, w.teamID, "fixture.owner", principal}); err != nil || export.Credential != credential || export.Certificate != header {
		t.Fatalf("the export %+v (%v)", export, err)
	}

	// The owner designates the person with that export and nothing else.
	contact := sha256.Sum256([]byte("owner@example.test"))
	receiver.expect(map[string]any{
		"app_id": "fixture", "installation_id": installationID, "role": "fixture.owner", "principal": principal,
		"credential_sha256": digest, "notice_contact_sha256": hex.EncodeToString(contact[:]),
	})
	designated := w.run(t, w.owner, "app", "role", "designate", "fixture", "--role", "fixture.owner", "--principal", principal,
		"--credential", path, "--notice-contact", "owner@example.test", "--yes").must(t)
	if !strings.Contains(string(designated.stderr), "kind human") || !strings.Contains(string(designated.stderr), awid.CredentialFingerprint(digest)) {
		t.Fatalf("the act shown:\n%s", designated.stderr)
	}

	// For a role whose designation names no notice contact, the owner's
	// next command has none, and it is exactly the command that designates.
	app.mu.Lock()
	app.scope = map[string]any{"installation_id": installationID, "role": "fixture.member", "principal": principal}
	app.mu.Unlock()
	memberPath := filepath.Join(t.TempDir(), "member.json")
	out, _ = register("fixture", "--role", "fixture.member", "--out", memberPath)
	memberNext := "aweb app role designate fixture --role fixture.member --principal " + principal + " --credential " + memberPath
	if out.exit != 0 || !strings.HasSuffix(string(out.stderr), "\n  "+memberNext+"\n") {
		t.Fatalf("register for a role without a notice contact: exit %d\n%s", out.exit, out.stderr)
	}
	receiver.expect(map[string]any{
		"app_id": "fixture", "installation_id": installationID, "role": "fixture.member", "principal": principal, "credential_sha256": digest,
	})
	w.run(t, w.owner, append(strings.Fields(memberNext)[1:], "--yes")...).must(t)

	// The app's refusal of a start is the command's, with its code.
	app.mu.Lock()
	app.scope = map[string]any{"installation_id": installationID, "role": "fixture.owner", "principal": "did:aw:2Zf4Lq8m3VYb9nKc5RjTs7Hd"}
	app.mu.Unlock()
	if out, code := register("fixture", "--role", "fixture.owner"); out.exit == 0 || code != "handoff_scope_invalid" {
		t.Fatalf("a refused start: exit %d code %q\nstdout: %s\nstderr: %s", out.exit, code, out.stdout, out.stderr)
	}

	// Once the app serves another manifest than the one the team installed,
	// nothing is started or signed from the new one until the team takes it.
	// The person's computer keeps the installed manifest, which has no such
	// role; the owner's, a new one each time here, cannot read it any more.
	starts, acts := len(app.starts), len(receiver.delivered())
	revoke := []string{"app", "role", "revoke", "fixture", "--role", "fixture.steward", "--principal", principal, "--yes"}
	w.ownerActWorld.app.publish(bytes.ReplaceAll(holderManifest(t, w.appOrigin, w.humanOrigin), []byte("fixture.owner"), []byte("fixture.steward")))
	if out, code := register("fixture", "--role", "fixture.steward"); out.exit == 0 || code != "role_not_declared" {
		t.Fatalf("a role the installed manifest does not have: exit %d code %q\n%s", out.exit, code, out.stdout)
	}
	changed := w.run(t, w.owner, revoke...)
	changed.refused(t, appmanifest.CodeVariantDigestMismatch)
	if !strings.Contains(string(changed.stdout), "aweb plugin update fixture") {
		t.Fatalf("a changed manifest is refused with no way on:\n%s", changed.stdout)
	}
	if len(app.starts) != starts || len(receiver.delivered()) != acts {
		t.Fatal("a manifest the team did not install started a handoff or an act")
	}
	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)
	receiver.expect(map[string]any{"app_id": "fixture", "installation_id": installationID, "role": "fixture.steward", "principal": principal})
	w.run(t, w.owner, revoke...).must(t)
}
