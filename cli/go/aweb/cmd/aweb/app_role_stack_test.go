package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// holderManifest is hookedManifest as a version 3 manifest whose owner_acts
// declare, at humanOrigin, one role that names a notice contact and one that
// only revokes.
func holderManifest(t *testing.T, origin, humanOrigin string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(hookedManifest(t, origin, ""), &doc); err != nil {
		t.Fatal(err)
	}
	doc["manifest_version"] = 3
	doc["owner_acts"] = map[string]any{
		"origin": humanOrigin,
		"roles": []any{
			map[string]any{
				"name": "fixture.owner", "label": "Owner", "notice_contact": true,
				"acts": []any{"human-credential.replace", "human-role.designate", "human-role.revoke"},
			},
			map[string]any{"name": "fixture.leaver", "label": "Leaver", "notice_contact": false, "acts": []any{"human-role.revoke"}},
			map[string]any{"name": "fixture.member", "label": "Member", "notice_contact": false, "acts": []any{"human-role.designate", "human-role.revoke"}},
		},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// ownerActReceiver stands at an app's human origin for the shared delivery
// route (docs/owner-act-delivery.md): it verifies each delivered act with the
// contract's verifier, under the team's registered key, for its own origin
// and the subject the test expects, and answers as the route does. The route
// itself is the app library's; this proves what the client sends.
type ownerActReceiver struct {
	teamID, teamKeyDID, audience string

	mu       sync.Mutex
	expected map[string]any
	nonces   map[string]bool
	applied  map[string]bool
	bodies   []map[string]any
	failWith int
	failCode string
	refusals []string
}

func (r *ownerActReceiver) expect(subject map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expected = subject
}

func (r *ownerActReceiver) fail(status int, code string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failWith, r.failCode = status, code
}

func (r *ownerActReceiver) delivered() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.bodies...)
}

func (r *ownerActReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	refuse := func(status int, code string) {
		r.refusals = append(r.refusals, code)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"detail":"` + code + `"}`))
	}
	if req.Method != http.MethodPost || req.URL.Path != ownerActDeliveryPath {
		http.NotFound(w, req)
		return
	}
	for name := range req.Header {
		if strings.HasPrefix(name, "X-Awid-") || name == "Authorization" {
			refuse(http.StatusBadRequest, "team_auth_not_allowed")
			return
		}
	}
	raw, _ := io.ReadAll(req.Body)
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		refuse(http.StatusUnprocessableEntity, "body_invalid")
		return
	}
	r.bodies = append(r.bodies, body)
	if r.failWith != 0 {
		refuse(r.failWith, r.failCode)
		return
	}
	encoded, _ := body["signing"].(string)
	signature, _ := body["signature"].(string)
	signing, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		refuse(http.StatusUnprocessableEntity, "body_invalid")
		return
	}
	if r.applied[encoded] {
		refuse(http.StatusConflict, "applied_earlier")
		return
	}
	act, err := awid.VerifyOwnerAct(signing, signature, awid.OwnerActVerifyOptions{
		TeamID: r.teamID, CurrentTeamKeyDID: r.teamKeyDID, Audience: r.audience,
		Acts: []string{"human-credential.replace", "human-role.designate", "human-role.revoke"},
		Now:  time.Now(), ExpectedSubject: r.expected, NonceUsed: func(nonce string) bool { return r.nonces[nonce] },
	})
	if err != nil {
		refuse(http.StatusForbidden, "owner_required")
		return
	}
	r.nonces[act.Nonce], r.applied[encoded] = true, true
	_ = json.NewEncoder(w).Encode(map[string]any{
		"act": act.Act, "principal": act.Subject["principal"], "effective_at": time.Now().UTC().Format(time.RFC3339),
	})
}

// The team owner designates a holder of an app role, replaces the holder's
// passkey and revokes the holding, with the built aweb against the real
// registry and server: the installation is the server's, the holder's
// certificate, the roster and the holder's ID tree are the registry's, and
// the act the app's human origin receives verifies under the team's
// registered key for exactly the holding.
func TestTheOwnerDesignatesReplacesAndRevokesAHolderOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	humanListener := bindFixtureTLS(t, "127.0.0.1", "localhost")
	w := newOwnerActWorld(t, ctx, 3, false, func(origin string) []byte { return holderManifest(t, origin, humanListener.origin) })
	receiver := &ownerActReceiver{
		teamID: w.teamID, teamKeyDID: didOf(w.teamKey), audience: humanListener.origin,
		nonces: map[string]bool{}, applied: map[string]bool{},
	}
	humanListener.serve(t, receiver)

	var installed pluginInstallOutput
	if err := json.Unmarshal(w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t).stdout, &installed); err != nil || installed.Provenance == nil {
		t.Fatalf("install answered %v", err)
	}
	installationID := installed.Provenance.RegisteredInstallationID

	// The holder is a registered person of the team's namespace, with a
	// global certificate in the team; an agent of the team is not a person.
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
	header, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := awconfig.HumanRecordDir(w.domain, principal)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := awconfig.LoadInstalledIDChain(directory)
	if err != nil || chain == nil {
		t.Fatalf("the person's installed chain: %v", err)
	}
	export := testHolderExport()
	export.AppID, export.OwnerActsOrigin, export.InstallationID = "fixture", humanListener.origin, installationID
	export.TeamID, export.Role, export.Principal, export.Certificate = w.teamID, "fixture.owner", principal, header
	export.Credential.RPID = "localhost"
	export.IDChain = chain.Bundle
	write := func(e holderCredentialExport) string {
		t.Helper()
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "export.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	credential := write(export)
	digest, err := export.Credential.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	contact := sha256.Sum256([]byte("owner@example.test"))
	holding := map[string]any{"app_id": "fixture", "installation_id": installationID, "role": "fixture.owner", "principal": principal}
	binding := map[string]any{"credential_sha256": digest, "notice_contact_sha256": hex.EncodeToString(contact[:])}
	for name, value := range holding {
		binding[name] = value
	}
	designate := func(extra ...string) hookRun {
		t.Helper()
		return w.run(t, w.owner, append([]string{"app", "role", "designate", "fixture", "--role", "fixture.owner", "--principal", principal}, extra...)...)
	}
	sent := func() int { return len(receiver.delivered()) }

	// Nothing is delivered for a request the client can refuse itself.
	receiver.expect(binding)
	w.run(t, w.owner, "app", "role", "designate", "absent", "--role", "fixture.owner", "--principal", principal, "--credential", credential, "--yes").refused(t, "app_installation_inactive")
	w.run(t, w.owner, "app", "role", "designate", "fixture", "--role", "fixture.none", "--principal", principal, "--credential", credential, "--yes").refused(t, "role_not_declared")
	w.run(t, w.other, "app", "role", "designate", "fixture", "--role", "fixture.owner", "--principal", principal, "--credential", credential, "--yes").refused(t, "owner_key_required")
	designate("--notice-contact", "owner@example.test", "--yes").refused(t, "credential_required")
	designate("--credential", credential, "--yes").refused(t, "notice_contact_mismatch")
	designate("--credential", credential, "--notice-contact", "owner@example.test").refused(t, "confirmation_required")
	w.run(t, w.owner, "app", "role", "designate", "fixture", "--role", "fixture.leaver", "--principal", principal, "--credential", credential, "--yes").refused(t, "holder_export_mismatch")
	other := export
	other.Principal = "did:aw:2Zf4Lq8m3VYb9nKc5RjTs7Hd"
	designate("--credential", write(other), "--notice-contact", "owner@example.test", "--yes").refused(t, "holder_export_mismatch")
	foreign := export
	foreign.Credential.RPID = "elsewhere.example"
	designate("--credential", write(foreign), "--notice-contact", "owner@example.test", "--yes").refused(t, "credential_rp_id_mismatch")
	if sent() != 0 {
		t.Fatalf("%d acts were delivered for requests the client refuses", sent())
	}

	// An agent's certificate with the person's chain is not the person's.
	agentKey := newKey(t)
	agentCert := w.admit(t, ctx, "agent", agentKey)
	agentHeader, err := awid.EncodeTeamCertificateHeader(agentCert)
	if err != nil {
		t.Fatal(err)
	}
	agent := export
	agent.Certificate = agentHeader
	designate("--credential", write(agent), "--notice-contact", "owner@example.test", "--yes").refused(t, "principal_not_member")

	// The holder's own chain must show a human: another person's chain says
	// nothing about this principal, and no chain says nothing at all.
	second := registeredPerson(t, ctx, w.stack, w.stack.RegistryURL, w.domain, w.namespaceKey)
	secondDirectory, err := awconfig.HumanRecordDir(w.domain, second.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	secondChain, err := awconfig.LoadInstalledIDChain(secondDirectory)
	if err != nil || secondChain == nil {
		t.Fatalf("the second person's installed chain: %v", err)
	}
	borrowed := export
	borrowed.IDChain = secondChain.Bundle
	designate("--credential", write(borrowed), "--notice-contact", "owner@example.test", "--yes").refused(t, "principal_not_human")

	// A member whose ID the team's registry does not hold is refused as the
	// known limit it is, not as an outage.
	abroadKey := newKey(t)
	abroadID := awid.ComputeStableID(abroadKey.Public().(ed25519.PublicKey))
	abroadCert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: w.teamID, MemberDIDKey: didOf(abroadKey), MemberDIDAW: abroadID, Alias: "abroad", IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, abroadCert, w.teamKey); err != nil {
		t.Fatalf("register the abroad member's certificate: %v", err)
	}
	abroadHeader, err := awid.EncodeTeamCertificateHeader(abroadCert)
	if err != nil {
		t.Fatal(err)
	}
	abroad := export
	abroad.Principal, abroad.Certificate = abroadID, abroadHeader
	refused := w.run(t, w.owner, "app", "role", "designate", "fixture", "--role", "fixture.owner", "--principal", abroadID,
		"--credential", write(abroad), "--notice-contact", "owner@example.test", "--yes")
	refused.refused(t, "principal_status_unavailable")
	limit := abroadID + "'s ID is not registered at team " + w.teamID + "'s registry (" + w.stack.RegistryURL +
		"); this version designates only holders whose ID is there, so it cannot designate them"
	if !strings.Contains(string(refused.stdout), limit) {
		t.Fatalf("the refusal does not say the limit:\n%s", refused.stdout)
	}
	if sent() != 0 {
		t.Fatalf("%d acts were delivered for a holder not shown to be a human member", sent())
	}

	// The owner sees the holder as the registry names it, then signs; the
	// human origin receives the act with the credential and the certificate.
	out := designate("--credential", credential, "--notice-contact", "owner@example.test", "--yes").must(t)
	for _, shown := range []string{"human-role.designate", w.teamID, humanListener.origin, "fixture.owner", principal, "alias person", "kind human", "localhost", awid.CredentialFingerprint(digest), "owner@example.test", didOf(w.teamKey)} {
		if !strings.Contains(string(out.stderr), shown) {
			t.Fatalf("the act shown lacks %q:\n%s", shown, out.stderr)
		}
	}
	var answer map[string]any
	if err := json.Unmarshal(out.stdout, &answer); err != nil || answer["act"] != "human-role.designate" || answer["principal"] != principal {
		t.Fatalf("designation answered %s (%v)", out.stdout, err)
	}
	bodies := receiver.delivered()
	if len(bodies) != 1 || bodies[0]["certificate"] != header || bodies[0]["notice_contact"] != "owner@example.test" {
		t.Fatalf("delivered %v", bodies)
	}
	wantCredential := map[string]any{"credential_id": export.Credential.CredentialID, "public_key": export.Credential.PublicKey, "rp_id": "localhost"}
	if !reflect.DeepEqual(bodies[0]["credential"], wantCredential) {
		t.Fatalf("delivered credential %v", bodies[0]["credential"])
	}

	// A replacement is the same binding under its own act.
	out = w.run(t, w.owner, "app", "credential", "replace", "fixture", "--role", "fixture.owner", "--principal", principal,
		"--credential", credential, "--notice-contact", "owner@example.test", "--yes").must(t)
	if err := json.Unmarshal(out.stdout, &answer); err != nil || answer["act"] != "human-credential.replace" {
		t.Fatalf("replacement answered %s (%v)", out.stdout, err)
	}

	// The app's refusal is the command's, with its code.
	receiver.expect(holding)
	receiver.fail(http.StatusForbidden, "holding_not_found")
	revoke := []string{"app", "role", "revoke", "fixture", "--role", "fixture.owner", "--principal", principal, "--yes"}
	w.run(t, w.owner, revoke...).refused(t, "holding_not_found")
	receiver.fail(0, "")

	// A revocation carries no credential, certificate or notice contact, and
	// a home without the team's key signs none.
	before := sent()
	w.run(t, w.other, revoke...).refused(t, "owner_key_required")
	out = w.run(t, w.owner, revoke...).must(t)
	if err := json.Unmarshal(out.stdout, &answer); err != nil || answer["act"] != "human-role.revoke" {
		t.Fatalf("revocation answered %s (%v)", out.stdout, err)
	}
	bodies = receiver.delivered()
	if len(bodies) != before+1 || len(bodies[before]) != 2 {
		t.Fatalf("a revocation delivered %v", bodies[before:])
	}

	// A key that is not the team's signs an act the receiver refuses.
	receiver.mu.Lock()
	receiver.teamKeyDID = didOf(newKey(t))
	receiver.mu.Unlock()
	w.run(t, w.owner, revoke...).refused(t, "owner_required")

	// applied_earlier means the act took effect only as the receiver's 409:
	// the same words under any other status are that answer's refusal.
	receiver.mu.Lock()
	receiver.teamKeyDID = didOf(w.teamKey)
	receiver.mu.Unlock()
	fields, err := newOwnerAct("human-role.revoke", w.teamID, humanListener.origin, w.teamKey, holding, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signing, signature, err := awid.SignOwnerAct(w.teamKey, fields)
	if err != nil {
		t.Fatal(err)
	}
	body := humanRoleActRequest{Act: "human-role.revoke"}.deliveryBody(signing, signature)
	for _, status := range []int{http.StatusForbidden, http.StatusServiceUnavailable, http.StatusFound, http.StatusBadRequest} {
		receiver.fail(status, "applied_earlier")
		if _, err := deliverOwnerAct(ctx, humanListener.origin, body); err == nil || errors.Is(err, errOwnerActAppliedEarlier) {
			t.Fatalf("%d applied_earlier: %v", status, err)
		}
	}
	receiver.fail(0, "")
	if _, err := deliverOwnerAct(ctx, humanListener.origin, body); err != nil {
		t.Fatal(err)
	}
	if _, err := deliverOwnerAct(ctx, humanListener.origin, body); !errors.Is(err, errOwnerActAppliedEarlier) {
		t.Fatalf("the receiver's 409: %v", err)
	}

	// A person the team has removed is not bound again: their certificate
	// still verifies under the team's key, and the roster no longer has it.
	if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert.CertificateID, w.teamKey); err != nil {
		t.Fatalf("revoke the person's certificate: %v", err)
	}
	before = sent()
	designate("--credential", credential, "--notice-contact", "owner@example.test", "--yes").refused(t, "principal_not_member")
	if sent() != before {
		t.Fatal("an act was delivered for a removed member")
	}
}
