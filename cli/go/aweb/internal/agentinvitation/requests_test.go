package agentinvitation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
)

// Use the actual canonical request/import/current-subject preparation owner,
// not a fabricated AdmissionSubject or another signed-artifact codec.
func preparedFixture(t *testing.T, global bool) (idexchange.AdmissionSubject, awid.IDChain) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "docs", "vectors", "id-certificates-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Keys map[string]struct {
			Seed string `json:"seed_hex"`
			Key  string `json:"did_key"`
		} `json:"keys"`
		Certificates map[string]struct {
			Signed map[string]any `json:"signed"`
		} `json:"certificates"`
		Statuses map[string]map[string]any `json:"status_fixtures"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	name, key := "coordinator", "coordinator"
	if global {
		name, key = "global-agent", "global_agent"
	}
	signed := vectors.Certificates[name].Signed
	leaf := signed["certificate"].(map[string]any)
	request := map[string]any{
		"v": 1, "type": "aweb.id-certificate-request", "operation": "issue",
		"request_id": "20000000-0000-4000-8000-000000000001", "invitation_id": "10000000-0000-4000-8000-000000000001", "old_certificate": nil,
		"id": leaf["id"], "domain": leaf["domain"], "parent": leaf["parent"], "kind": leaf["kind"], "subject_key": vectors.Keys[key].Key,
	}
	seed, _ := hex.DecodeString(vectors.Keys[key].Seed)
	raw, err := awid.SignIDCertificateRequest(request, awid.KeySigner(ed25519.NewKeyFromSeed(seed)))
	if err != nil {
		t.Fatal(err)
	}
	parent := vectors.Certificates["alice"].Signed
	chain := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{parent, signed}}
	response, err := awid.EncodeIDCertificateResponse(request["request_id"].(string), chain)
	if err != nil {
		t.Fatal(err)
	}
	status := vectors.Statuses["normal"]
	var controller any
	for _, e := range status["namespace"].(map[string]any)["epochs"].([]any) {
		epoch := e.(map[string]any)
		if epoch["retired_at"] == nil {
			controller = epoch["did_key"]
		}
	}
	age := float64(0)
	evidence := &awid.IDChainEvidence{Status: status, AgeSeconds: &age, NamespaceAuthority: map[string]any{"domain": leaf["domain"], "dns_name": "_awid." + leaf["domain"].(string), "inherited": false, "controller_key": controller}}
	prepared, err := idexchange.PrepareAdmissionSubject(raw, response, leaf["parent"].(map[string]any)["id"].(string), evidence)
	if err != nil {
		t.Fatal(err)
	}
	starter, err := awid.IDChainFromBundle(map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{parent}})
	if err != nil {
		t.Fatal(err)
	}
	return prepared, starter
}

func tokenFixture(t *testing.T, padding int) awid.HostedInvitationToken {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_request_fixture_secret", "a": "https://service.example.test/mount/api", "extra": strings.Repeat("x", padding)})
	token, err := awid.ParseHostedInvitationToken("aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(b))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func fields(t *testing.T, request Request, names ...string) map[string]json.RawMessage {
	t.Helper()
	var got map[string]json.RawMessage
	if err := json.Unmarshal(request.Body(), &got); err != nil || len(got) != len(names) {
		t.Fatal("request has the wrong closed top-level shape")
	}
	for _, name := range names {
		if _, present := got[name]; !present {
			t.Fatal("request lost a required field")
		}
	}
	return got
}

func TestMintKeepsPreparedSubjectWithoutAStarterBodyCarrier(t *testing.T) {
	for _, global := range []bool{false, true} {
		prepared, starter := preparedFixture(t, global)
		human := starter.Leaf().ID()
		seconds := uint64(60)
		r, err := BuildMint(prepared, MintOptions{ForHuman: &human, AliasHint: " Ada_1 ", ExpiresInSeconds: &seconds})
		if err != nil || r.Operation() != awid.AgentInvitationMint {
			t.Fatal("valid prepared mint refused")
		}
		got := fields(t, r, "subject_id", "subject_did_key", "subject_id_chain", "for_human", "alias_hint", "expires_in_seconds")
		wantID, _ := json.Marshal(prepared.Subject().ID)
		wantKey, _ := json.Marshal(prepared.Subject().DIDKey)
		wantSubject, _ := json.Marshal(prepared.Chain())
		if !bytes.Equal(got["subject_id"], wantID) || !bytes.Equal(got["subject_did_key"], wantKey) || !bytes.Equal(got["subject_id_chain"], wantSubject) {
			t.Fatal("prepared subject chain was substituted")
		}
		if string(got["alias_hint"]) != `"Ada_1"` || string(got["expires_in_seconds"]) != "60" {
			t.Fatal("selected hint or integer lifetime lost")
		}
		before := r.Body()
		human, seconds = "changed", 999
		if !bytes.Equal(before, r.Body()) {
			t.Fatal("options mutation changed the retained request")
		}
		r, err = BuildMint(prepared, MintOptions{})
		if err != nil {
			t.Fatal(err)
		}
		fields(t, r, "subject_id", "subject_did_key", "subject_id_chain")
	}
}

func TestAcceptDerivesScopeAndOnlyOneFinalLabel(t *testing.T) {
	for _, global := range []bool{false, true} {
		prepared, _ := preparedFixture(t, global)
		token := tokenFixture(t, 0)
		r, err := BuildAccept(prepared, token, " Ada_1 ")
		if err != nil || r.Operation() != awid.AgentInvitationAccept {
			t.Fatal("prepared acceptance refused")
		}
		scope, labelKey, label := "local", "alias", "Ada_1"
		if global {
			scope, labelKey, label = "global", "name", "ada_1"
		}
		got := fields(t, r, "token", "subject_id", "subject_did_key", "subject_id_chain", "identity_scope", labelKey)
		for key, want := range map[string]string{"token": token.Encoded(), "subject_id": prepared.Subject().ID, "subject_did_key": prepared.Subject().DIDKey, "identity_scope": scope, labelKey: label} {
			encoded, _ := json.Marshal(want)
			if !bytes.Equal(got[key], encoded) {
				t.Fatal("accept changed an original operand or scope")
			}
		}
	}
}

func TestRequestRefusalsHaveNoBodyOrOperation(t *testing.T) {
	prepared, _ := preparedFixture(t, false)
	token := tokenFixture(t, 0)
	empty := ""
	badHuman := "did:key:not-a-person"
	zero, over := uint64(59), uint64(2592001)
	for name, build := range map[string]func() (Request, error){
		"zero-subject-mint":   func() (Request, error) { return BuildMint(idexchange.AdmissionSubject{}, MintOptions{}) },
		"zero-subject-accept": func() (Request, error) { return BuildAccept(idexchange.AdmissionSubject{}, token, "ada") },
		"zero-token-inspect":  func() (Request, error) { return BuildInspect(awid.HostedInvitationToken{}) },
		"large-token-inspect": func() (Request, error) { return BuildInspect(tokenFixture(t, 256)) },
		"zero-token-accept":   func() (Request, error) { return BuildAccept(prepared, awid.HostedInvitationToken{}, "ada") },
		"empty-condition":     func() (Request, error) { return BuildMint(prepared, MintOptions{ForHuman: &empty}) },
		"invalid-condition":   func() (Request, error) { return BuildMint(prepared, MintOptions{ForHuman: &badHuman}) },
		"low-lifetime":        func() (Request, error) { return BuildMint(prepared, MintOptions{ExpiresInSeconds: &zero}) },
		"high-lifetime":       func() (Request, error) { return BuildMint(prepared, MintOptions{ExpiresInSeconds: &over}) },
		"bad-hint":            func() (Request, error) { return BuildMint(prepared, MintOptions{AliasHint: "../bad"}) },
		"long-hint":           func() (Request, error) { return BuildMint(prepared, MintOptions{AliasHint: strings.Repeat("a", 65)}) },
		"empty-label":         func() (Request, error) { return BuildAccept(prepared, token, " ") },
		"long-label":          func() (Request, error) { return BuildAccept(prepared, token, strings.Repeat("a", 65)) },
		"bad-label":           func() (Request, error) { return BuildAccept(prepared, token, "../bad") },
	} {
		t.Run(name, func(t *testing.T) {
			r, err := build()
			if err == nil || r.Operation() != 0 || r.Body() != nil || strings.Contains(err.Error(), token.Encoded()) || strings.Contains(err.Error(), "request_fixture_secret") {
				t.Fatal("invalid construction retained a request or exposed a bearer")
			}
		})
	}
}

func TestMemberLabelBoundary(t *testing.T) {
	label := strings.Repeat("A", 64)
	for _, global := range []bool{false, true} {
		prepared, _ := preparedFixture(t, global)
		r, err := BuildMint(prepared, MintOptions{AliasHint: label})
		if err != nil {
			t.Fatal("valid exact-limit hint refused")
		}
		got := fields(t, r, "subject_id", "subject_did_key", "subject_id_chain", "alias_hint")
		if string(got["alias_hint"]) != `"`+label+`"` {
			t.Fatal("exact-limit hint changed")
		}
		if _, err := BuildAccept(prepared, tokenFixture(t, 0), label); err != nil {
			t.Fatal("valid exact-limit local alias or global name refused")
		}
	}
}

func TestMintLifetimeAndWholeTokenDTOBounds(t *testing.T) {
	prepared, _ := preparedFixture(t, false)
	for _, seconds := range []uint64{60, 2592000} {
		r, err := BuildMint(prepared, MintOptions{ExpiresInSeconds: &seconds})
		if err != nil {
			t.Fatal("valid lifetime boundary refused")
		}
		got := fields(t, r, "subject_id", "subject_did_key", "subject_id_chain", "expires_in_seconds")
		if string(got["expires_in_seconds"]) != fmt.Sprint(seconds) {
			t.Fatal("lifetime was defaulted or changed")
		}
	}
	found := false
	for padding := 0; padding < 256; padding++ {
		token := tokenFixture(t, padding)
		if len(token.Encoded()) == 256 {
			found = true
			r, err := BuildInspect(token)
			if err != nil || r.Operation() != awid.AgentInvitationInspect {
				t.Fatal("whole token at service bound refused")
			}
		} else if found && len(token.Encoded()) > 256 {
			r, err := BuildAccept(prepared, token, "ada")
			if err == nil || r.Operation() != 0 || r.Body() != nil {
				t.Fatal("whole token above service bound accepted")
			}
			return
		}
	}
	t.Fatal("fixture did not straddle the service token bound")
}

func TestInspectAndRequestSnapshotsWithholdBearers(t *testing.T) {
	token := tokenFixture(t, 0)
	r, err := BuildInspect(token)
	if err != nil || r.Operation() != awid.AgentInvitationInspect {
		t.Fatal("valid inspect refused")
	}
	got := fields(t, r, "token")
	want, _ := json.Marshal(token.Encoded())
	if !bytes.Equal(got["token"], want) {
		t.Fatal("inspect did not retain the whole original encoded token")
	}
	copy := r.Body()
	copy[0] = '!'
	if bytes.Equal(copy, r.Body()) || !json.Valid(r.Body()) {
		t.Fatal("Body did not return an independent copy")
	}
	container := struct{ request Request }{r}
	for _, value := range []any{r, &r, container, &container} {
		for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
			out := fmt.Sprintf(verb, value)
			if strings.Contains(out, token.Encoded()) || strings.Contains(out, "request_fixture_secret") {
				t.Fatal("formatting exposed a bearer")
			}
		}
	}
	encoded, _ := json.Marshal(r)
	if !reflect.DeepEqual(encoded, []byte("{}")) {
		t.Fatal("JSON exposed request data")
	}
}

// Composition only: public vector keys in an interactive fixture signer and a
// real HTTP receiver. This proves selected-chain transport, not current starter
// authority, a keychain session or an invitation service's acceptance.
func TestMintCarriesTheSelectedStarterChainOnlyInTheHeader(t *testing.T) {
	prepared, person := preparedFixture(t, true)
	local, _ := preparedFixture(t, false)
	agent, err := awid.IDChainFromBundle(local.Chain())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "docs", "vectors", "id-certificates-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Keys map[string]struct {
			Seed string `json:"seed_hex"`
			Key  string `json:"did_key"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for name, starter := range map[string]awid.IDChain{"person": person, "carried-local-agent": agent} {
		t.Run(name, func(t *testing.T) {
			keyName, scope, stableID := "alice", awid.IdentityModeGlobal, starter.Leaf().ID()
			if name == "carried-local-agent" {
				keyName, scope, stableID = "coordinator", awid.IdentityModeLocal, ""
			}
			fixture := vectors.Keys[keyName]
			did := fixture.Key
			seed, err := hex.DecodeString(fixture.Seed)
			if err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(seed)
			cert, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{Team: "crew:example.test", MemberDIDKey: did, MemberDIDAW: stableID, Alias: "starter", IdentityScope: scope})
			if err != nil {
				t.Fatal(err)
			}
			request, err := BuildMint(prepared, MintOptions{})
			if err != nil {
				t.Fatal(err)
			}
			expectedHeader, err := awid.EncodeIDChainHeader(starter.Bundle())
			if err != nil {
				t.Fatal(err)
			}
			subjectHeader, err := awid.EncodeIDChainHeader(prepared.Chain())
			if err != nil || expectedHeader == subjectHeader {
				t.Fatal("fixture did not distinguish starter and subject")
			}
			fields(t, request, "subject_id", "subject_did_key", "subject_id_chain")
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/spawn/agent-invitations" || !bytes.Equal(body, request.Body()) {
					t.Error("mint target or original body changed")
				}
				if r.Header.Get(awid.HeaderIDChain) != expectedHeader {
					t.Error("starter chain header omitted or replaced by subject chain")
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			client, err := awid.NewWithInteractiveSigner(server.URL+"/api", did, cert, func(payload []byte, _ string) (string, []byte, error) { return did, ed25519.Sign(key, payload), nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := client.SetIDChain(starter.Bundle()); err != nil {
				t.Fatal(err)
			}
			if _, err := client.PostAgentInvitation(context.Background(), request.Operation(), request.Body()); err != nil || hits.Load() != 1 {
				t.Fatal("mint did not make one selected-service request", err)
			}
		})
	}
}

// A person accepts an address invitation with their own registered chain:
// always global, under one final name, with the same closed shape as the
// fixed-subject accept.
func TestPersonAcceptIsTheClosedGlobalAcceptOfTheSelectedPerson(t *testing.T) {
	_, person := preparedFixture(t, false)
	leaf := person.Leaf()
	subject := awid.IDChainSubject{ID: leaf.ID(), DIDKey: "did:key:z6MkpersonCurrentKeyAfterAnyRotation"}
	token := tokenFixture(t, 0)
	r, err := BuildPersonAccept(subject, person, token, " Bob_1 ")
	if err != nil || r.Operation() != awid.AgentInvitationAccept {
		t.Fatalf("a person's acceptance was refused: %v", err)
	}
	got := fields(t, r, "token", "subject_id", "subject_did_key", "subject_id_chain", "identity_scope", "name")
	for key, want := range map[string]string{"token": token.Encoded(), "subject_id": subject.ID, "subject_did_key": subject.DIDKey, "identity_scope": "global", "name": "bob_1"} {
		encoded, _ := json.Marshal(want)
		if !bytes.Equal(got[key], encoded) {
			t.Fatalf("person accept changed %s: %s", key, got[key])
		}
	}
	chain, _ := json.Marshal(person.Bundle())
	if !bytes.Equal(got["subject_id_chain"], chain) {
		t.Fatal("person accept substituted the person's chain")
	}

	other := subject
	other.ID = "did:aw:someoneElse"
	if r, err := BuildPersonAccept(other, person, token, "bob"); err == nil || r.Operation() != 0 {
		t.Fatal("an ID the chain does not certify was accepted")
	}
	local := awid.IDChainSubject{ID: subject.DIDKey, DIDKey: subject.DIDKey}
	if _, err := BuildPersonAccept(local, person, token, "bob"); err == nil {
		t.Fatal("a local subject was accepted as a person")
	}
	if _, err := BuildPersonAccept(subject, person, token, "-bob"); err == nil {
		t.Fatal("an invalid name was accepted")
	}
	if _, err := BuildPersonAccept(subject, person, tokenFixture(t, 300), "bob"); err == nil {
		t.Fatal("an oversized token was accepted")
	}
}

// A hosted team's address invitation: the bare team name in the inviter's
// organisation, the normalised address, an optional proposed name and an
// optional lifetime; nothing else.
func TestMemberInvitationIsTheClosedAddressMint(t *testing.T) {
	seconds := uint64(3600)
	var said bytes.Buffer
	told, err := TellIDIssue(&said, "builders:acme.aweb.ai")
	if err != nil || said.String() != "If they have no ID yet, acme.aweb.ai gives them one when they accept.\n" {
		t.Fatalf("the inviter is told %q, %v", said.String(), err)
	}
	r, err := BuildMemberInvitation("builders:acme.aweb.ai", " Bob@Example.COM ", " Bob_1 ", &seconds, false, told)
	if err != nil || r.Operation() != awid.MemberInvitationMint {
		t.Fatalf("a valid address invitation was refused: %v", err)
	}
	got := fields(t, r, "team", "address", "alias_hint", "expires_in_seconds", "issue_id")
	for key, want := range map[string]string{"team": `"builders"`, "address": `"bob@example.com"`, "alias_hint": `"Bob_1"`, "expires_in_seconds": "3600", "issue_id": "true"} {
		if string(got[key]) != want {
			t.Errorf("%s is %s, want %s", key, got[key], want)
		}
	}
	r, err = BuildMemberInvitation("builders:acme.aweb.ai", "bob@example.com", "", nil, false, told)
	if err != nil {
		t.Fatal(err)
	}
	fields(t, r, "team", "address", "issue_id")
	r, err = BuildMemberInvitation("builders:acme.aweb.ai", "bob@example.com", "", nil, true, told)
	if err != nil || string(fields(t, r, "team", "address", "replace", "issue_id")["replace"]) != "true" {
		t.Fatalf("a replacing invitation: %v", err)
	}

	// Nobody signs that they agree without having been told, or told of another
	// team, or where it could not be shown.
	if _, err := BuildMemberInvitation("builders:acme.aweb.ai", "bob@example.com", "", nil, false, IDIssueTold{}); err == nil {
		t.Error("an inviter who was told nothing agreed")
	}
	if _, err := BuildMemberInvitation("builders:other.aweb.ai", "bob@example.com", "", nil, false, told); err == nil {
		t.Error("an inviter who was told of another organisation agreed")
	}
	if _, err := TellIDIssue(failingWriter{}, "builders:acme.aweb.ai"); err == nil {
		t.Error("an inviter who could not be told agreed")
	}

	tooLong := uint64(2592001)
	for name, build := range map[string]func() (Request, error){
		"not a team id": func() (Request, error) {
			return BuildMemberInvitation("builders", "bob@example.com", "", nil, false, told)
		},
		"admin team": func() (Request, error) {
			return BuildMemberInvitation("admin:acme.aweb.ai", "bob@example.com", "", nil, false, told)
		},
		"not an address": func() (Request, error) {
			return BuildMemberInvitation("builders:acme.aweb.ai", "bob", "", nil, false, told)
		},
		"bad name": func() (Request, error) {
			return BuildMemberInvitation("builders:acme.aweb.ai", "bob@example.com", "-bob", nil, false, told)
		},
		"long lifetime": func() (Request, error) {
			return BuildMemberInvitation("builders:acme.aweb.ai", "bob@example.com", "", &tooLong, false, told)
		},
	} {
		if r, err := build(); err == nil || r.Operation() != 0 {
			t.Errorf("%s was accepted", name)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// A seat a machine made on its owner's act accepts with the machine's
// statement beside the token: today's local accept and those two members,
// and never for a registered subject.
func TestMachineSeatAcceptIsTheLocalAcceptWithTheMachinesStatement(t *testing.T) {
	prepared, _ := preparedFixture(t, false)
	token := tokenFixture(t, 0)
	plain, err := BuildAccept(prepared, token, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	r, err := BuildMachineSeatAccept(prepared, token, "dev-1", `{"v":1}`, strings.Repeat("A", 86))
	if err != nil || r.Operation() != awid.AgentInvitationAccept {
		t.Fatalf("refused: %v", err)
	}
	var got, base map[string]json.RawMessage
	if json.Unmarshal(r.Body(), &got) != nil || json.Unmarshal(plain.Body(), &base) != nil {
		t.Fatal("bodies do not parse")
	}
	if string(got["machine_statement"]) != `"{\"v\":1}"` || string(got["machine_signature"]) != `"`+strings.Repeat("A", 86)+`"` || string(got["identity_scope"]) != `"local"` {
		t.Fatalf("the body is %s", r.Body())
	}
	delete(got, "machine_statement")
	delete(got, "machine_signature")
	if len(got) != len(base) {
		t.Fatalf("members beyond the local accept's: %s", r.Body())
	}
	for key, want := range base {
		if !bytes.Equal(got[key], want) {
			t.Fatalf("%s differs from the local accept's", key)
		}
	}
	if _, err := BuildMachineSeatAccept(prepared, token, "dev-1", "", strings.Repeat("A", 86)); err == nil {
		t.Fatal("built with no statement")
	}
	if _, err := BuildMachineSeatAccept(prepared, token, "dev-1", `{"v":1}`, "short"); err == nil {
		t.Fatal("built with no signature")
	}
	registered, _ := preparedFixture(t, true)
	if _, err := BuildMachineSeatAccept(registered, token, "dev-1", `{"v":1}`, strings.Repeat("A", 86)); err == nil {
		t.Fatal("built for a registered subject")
	}
}
