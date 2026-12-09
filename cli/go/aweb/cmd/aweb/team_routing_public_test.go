package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A local HTTP evidence peer, not an AWID-policy or hosted-service fixture.
// Native CLI/preflight and the real signature/authority owners consume it.
type publicRoutingPeer struct {
	home, domain, team, teamID, base, registry string
	resolver                                   staticTXTResolver
	act                                        awid.TeamKeyActRecord
	record                                     map[string]any
	namespace                                  map[string]any
	signature                                  string
	serverStatus                               int
	metadata                                   bool
	metadataStatus                             int
	metadataCode, metadataMessage              string
	actStatus                                  int
	actReads                                   atomic.Int32
	otherReads                                 atomic.Int32
}

func newPublicRoutingPeer(t *testing.T, change func(*publicRoutingPeer, ed25519.PrivateKey, ed25519.PrivateKey)) *publicRoutingPeer {
	t.Helper()
	t.Setenv("APP_ENV", "development")
	t.Setenv("AWEB_FEDERATION_TEST", "1")
	controller, teamKey := newKey(t), newKey(t)
	p := &publicRoutingPeer{home: filepath.Join(canonicalDir(t), "reader"), domain: "routing.example.com", team: "builders", teamID: "builders:routing.example.com", base: "https://service.example/api", metadataStatus: 403, metadataCode: "team_private", metadataMessage: "team is private", actStatus: 200, serverStatus: 200}
	if err := standinghome.WriteMarker(p.home); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		prefix := "/v1/namespaces/" + p.domain + "/teams/" + p.team
		switch r.URL.Path {
		case "/v1/namespaces/" + p.domain:
			if p.namespace == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(p.namespace)
		case prefix:
			if !p.metadata {
				w.WriteHeader(p.metadataStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"detail": map[string]any{"code": p.metadataCode, "message": p.metadataMessage}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"team_id": p.teamID, "domain": p.domain, "name": p.team, "team_did_key": didOf(teamKey), "visibility": "private"})
		case prefix + "/server":
			if p.serverStatus != 200 {
				w.WriteHeader(p.serverStatus)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"record": p.record, "signature": p.signature})
		case prefix + "/key-act":
			p.actReads.Add(1)
			if p.actStatus != 200 {
				w.WriteHeader(p.actStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"detail": "authority unavailable"})
				return
			}
			_ = json.NewEncoder(w).Encode(p.act)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	p.registry = server.URL
	if err := standinghome.SaveControllerMeta(p.home, p.domain, &awconfig.ControllerMeta{Domain: p.domain, ControllerDID: didOf(controller), RegistryURL: p.registry, CreatedAt: "2026-12-06T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	p.resolver = staticTXTResolver{awid.AWIDTXTName(p.domain): {"awid=v1; controller=" + didOf(controller) + ";"}}
	p.act = p.signedAct(t, controller, "create_team", didOf(teamKey))
	p.record = awid.NewTeamServerRecord(p.teamID, didOf(teamKey), p.base, time.Now().UTC())
	var err error
	p.signature, err = awid.SignTeamServerRecord(teamKey, p.record)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(p, controller, teamKey)
	}
	return p
}
func (p *publicRoutingPeer) signedAct(t *testing.T, key ed25519.PrivateKey, operation, current string) awid.TeamKeyActRecord {
	t.Helper()
	claim := "team_did_key"
	if operation == "rotate_team_key" {
		claim = "new_team_did_key"
	}
	payload, err := awid.ControllerRequestPayload(p.registry, "POST", "/v1/namespaces/"+p.domain+"/teams", []byte("{}"), time.Now().UTC().Format(time.RFC3339), p.domain, operation, map[string]any{"name": p.team, claim: current})
	if err != nil {
		t.Fatal(err)
	}
	return awid.TeamKeyActRecord{TeamID: p.teamID, TeamDIDKey: current, SignerDIDKey: didOf(key), SignedPayload: base64.RawURLEncoding.EncodeToString(payload), Signature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, payload))}
}
func (p *publicRoutingPeer) bound() seatBindingTeam {
	return seatBindingTeam{ID: p.teamID, Namespace: p.domain, Name: p.team, RegistryURL: p.registry, ReaderHome: p.home, ServiceOrigin: "https://service.example", APIBase: p.base}
}

func TestPublicTeamRoutingNativeRead(t *testing.T) {
	cases := []struct {
		name, code string
		change     func(*publicRoutingPeer, ed25519.PrivateKey, ed25519.PrivateKey)
	}{
		{"private create routing", "", nil},
		{"private rotated routing", "", func(p *publicRoutingPeer, c, k ed25519.PrivateKey) {
			p.act = p.signedAct(t, c, "rotate_team_key", didOf(k))
		}},
		{"wrong controller signer", "team_routing_mismatch", func(p *publicRoutingPeer, _, k ed25519.PrivateKey) {
			p.act = p.signedAct(t, newKey(t), "create_team", didOf(k))
		}},
		{"wrong outer team", "team_routing_mismatch", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.act.TeamID = "other:routing.example" }},
		{"wrong outer key", "team_routing_mismatch", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.act.TeamDIDKey = didOf(newKey(t)) }},
		{"bad act signature", "team_routing_mismatch", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) {
			p.act.Signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}},
		{"bad server signature", "team_routing_mismatch", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) {
			p.signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}},
		{"wrong server team", "team_routing_mismatch", func(p *publicRoutingPeer, _, k ed25519.PrivateKey) {
			p.record["team_id"] = "other:routing.example"
			p.signature, _ = awid.SignTeamServerRecord(k, p.record)
		}},
		{"wrong server key", "team_routing_mismatch", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) {
			k := newKey(t)
			p.record["team_did_key"] = didOf(k)
			p.signature, _ = awid.SignTeamServerRecord(k, p.record)
		}},
		{"unavailable key authority", "team_routing_unavailable", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.actStatus = 503 }},
		{"missing key authority", "team_routing_unavailable", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.actStatus = 404 }},
		{"witnessed child controller", "", func(p *publicRoutingPeer, c, k ed25519.PrivateKey) {
			parent := didOf(newKey(t))
			delete(p.resolver, awid.AWIDTXTName(p.domain))
			p.resolver[awid.AWIDTXTName("example.com")] = []string{"awid=v1; controller=" + parent + ";"}
			p.namespace = map[string]any{"domain": p.domain, "controller_did": didOf(c), "delegation": map[string]any{"parent_domain": "example.com", "parent_controller_key": parent, "controller_key": didOf(c)}}
		}},
		{"missing child witness", "team_routing_unavailable", func(p *publicRoutingPeer, c, k ed25519.PrivateKey) {
			delete(p.resolver, awid.AWIDTXTName(p.domain))
			p.resolver[awid.AWIDTXTName("example.com")] = []string{"awid=v1; controller=" + didOf(newKey(t)) + ";"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPublicRoutingPeer(t, tc.change)
			answer := runCommandLine(t, p.resolver, p.home, "id", "team", "show-server", "--team", p.team, "--namespace", p.domain)
			var out map[string]any
			if err := json.Unmarshal(answer.stdout, &out); err != nil {
				t.Fatalf("not JSON: %q (%s)", answer.stdout, answer.stderr)
			}
			if tc.code == "" {
				if answer.exit != 0 || out["team_id"] != p.teamID || out["server_url"] != p.base || out["registry_url"] != p.registry {
					t.Fatalf("uncredentialed routing refused: exit%d %s (%s)", answer.exit, answer.stdout, answer.stderr)
				}
				facts, err := checkSeatBindingTeam(context.Background(), p.bound(), p.resolver)
				if err != nil || !facts.Verified {
					t.Fatalf("preflight: %+v %v", facts, err)
				}
				bound := p.bound()
				bound.APIBase = "https://elsewhere.example/api"
				_, err = checkSeatBindingTeam(context.Background(), bound, p.resolver)
				requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
			} else {
				errBody, ok := out["error"].(map[string]any)
				if !ok || answer.exit == 0 || errBody["code"] != tc.code {
					t.Fatalf("want %s refusal: exit%d %s (%s)", tc.code, answer.exit, answer.stdout, answer.stderr)
				}
				next := "ask the namespace controller"
				if tc.code == "team_routing_unavailable" {
					next = "then retry"
				}
				if !strings.Contains(errBody["message"].(string), next) {
					t.Fatalf("refusal has no actionable next step: %v", errBody)
				}
				_, err := checkSeatBindingTeam(context.Background(), p.bound(), p.resolver)
				code, exit := codeSeatBindingMismatch, 2
				if tc.code == "team_routing_unavailable" {
					code, exit = codeSeatBindingUnavailable, 1
				}
				requireSeatBindingRefusal(t, err, code, exit)
			}
		})
	}
}

func TestPublicTeamRoutingSelectorIsExact(t *testing.T) {
	for _, tc := range []struct {
		status        int
		code, message string
	}{
		{403, "permission_denied", "the word team_private is prose, not this refusal"},
		{403, "", "team_private"},
		{401, "team_private", "private"},
	} {
		t.Run(fmt.Sprintf("%d/%q", tc.status, tc.code), func(t *testing.T) {
			p := newPublicRoutingPeer(t, func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) {
				p.metadataStatus = tc.status
				p.metadataCode = tc.code
				p.metadataMessage = tc.message
			})
			answer := runCommandLine(t, p.resolver, p.home, "id", "team", "show-server", "--team", p.team, "--namespace", p.domain)
			if answer.exit == 0 || p.actReads.Load() != 0 {
				t.Fatalf("unrelated refusal selected public authority: exit%d acts%d %s", answer.exit, p.actReads.Load(), answer.stdout)
			}
		})
	}
}
func TestPublicTeamRoutingKeepsAuthorizedMetadataRead(t *testing.T) {
	p := newPublicRoutingPeer(t, func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.metadata = true; p.actStatus = 503 })
	answer := runCommandLine(t, p.resolver, p.home, "id", "team", "show-server", "--team", p.team, "--namespace", p.domain)
	if answer.exit != 0 || p.actReads.Load() != 0 || !strings.Contains(string(answer.stdout), p.teamID) {
		t.Fatalf("existing metadata read changed: exit%d acts%d %s", answer.exit, p.actReads.Load(), answer.stdout)
	}
}

// A server record that does not verify under the key an authorised member
// read returns is a routing mismatch, as it is under public routing: the
// registry answered, and its record disagrees.
func TestAuthorizedTeamReadRefusesARecordThatDoesNotVerify(t *testing.T) {
	cases := []struct {
		name   string
		change func(*publicRoutingPeer, ed25519.PrivateKey, ed25519.PrivateKey)
	}{
		{"bad server signature", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) {
			p.signature = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}},
		{"another team's record", func(p *publicRoutingPeer, _, k ed25519.PrivateKey) {
			p.record["team_id"] = "other:routing.example"
			p.signature, _ = awid.SignTeamServerRecord(k, p.record)
		}},
		{"a record under another key", func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) {
			k := newKey(t)
			p.record["team_did_key"] = didOf(k)
			p.signature, _ = awid.SignTeamServerRecord(k, p.record)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPublicRoutingPeer(t, func(p *publicRoutingPeer, c, k ed25519.PrivateKey) {
				p.metadata = true
				tc.change(p, c, k)
			})
			answer := runCommandLine(t, p.resolver, p.home, "id", "team", "show-server", "--team", p.team, "--namespace", p.domain)
			refused := answer.refusal(t)
			if refused["code"] != codeTeamRoutingMismatch || p.actReads.Load() != 0 || !strings.Contains(refused["message"].(string), "republish") {
				t.Fatalf("an authorised read of a record that does not verify: %v, acts %d", refused, p.actReads.Load())
			}
			_, err := checkSeatBindingTeam(context.Background(), p.bound(), p.resolver)
			requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
		})
	}
}

func TestPublicTeamRoutingKeepsMissingServerClassification(t *testing.T) {
	p := newPublicRoutingPeer(t, func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.serverStatus = 404 })
	answer := runCommandLine(t, p.resolver, p.home, "id", "team", "show-server", "--team", p.team, "--namespace", p.domain)
	refused := answer.refusal(t)
	if refused["classification"] != "team_server_record_missing" || p.actReads.Load() != 0 {
		t.Fatalf("missing server selected public key authority: %v acts%d", refused, p.actReads.Load())
	}
	_, err := checkSeatBindingTeam(context.Background(), p.bound(), p.resolver)
	requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
}

// The transport's parsed Code is the selector, not its free-form Detail or
// HasCode's trimming. HTTP codes have already passed the transport sanitizer.
func TestPublicTeamRoutingTypedSelectorAndFriendlyCause(t *testing.T) {
	for _, signed := range []bool{false, true} {
		original := &awid.RegistryError{StatusCode: 403, Code: awid.RegistryCodeTeamPrivate, Detail: "private"}
		friendly := friendlyTeamReadError(original, "builders:routing.example", signed)
		var found *awid.RegistryError
		if !errors.As(friendly, &found) || found != original || !privateTeamMetadataRefusal(friendly) {
			t.Fatalf("friendly text lost typed cause: %v", friendly)
		}
		if !strings.Contains(friendly.Error(), "home") || !strings.Contains(friendly.Error(), "private") {
			t.Fatalf("operator diagnosis lost: %v", friendly)
		}
	}
	for _, e := range []*awid.RegistryError{
		{StatusCode: 403, Code: " team_private"}, {StatusCode: 403, Code: "TEAM_PRIVATE"},
		{StatusCode: 403, Detail: "team_private"}, {StatusCode: 401, Code: awid.RegistryCodeTeamPrivate},
	} {
		if privateTeamMetadataRefusal(fmt.Errorf("wrapped: %w", e)) {
			t.Fatalf("selected unrelated parsed refusal: %+v", e)
		}
	}
}

// The composed native hosted branch must consume the same public proof and
// preserve its refusal mapping without using a controller signing key.
// Its HTTP answers are an explicit evidence peer, not hosted acceptance.
func TestPublicTeamRoutingHostedProfile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*publicRoutingPeer, ed25519.PrivateKey, ed25519.PrivateKey)
		prepare func(*testing.T, *publicRoutingPeer)
		code    string
		exit    int
		message string
	}{
		{name: "current create"},
		{name: "current rotation", change: func(p *publicRoutingPeer, c, k ed25519.PrivateKey) {
			p.act = p.signedAct(t, c, "rotate_team_key", didOf(k))
		}},
		{name: "wrong controller", change: func(p *publicRoutingPeer, _, k ed25519.PrivateKey) {
			p.act = p.signedAct(t, newKey(t), "create_team", didOf(k))
		}, code: codeSeatBindingMismatch, exit: 2},
		{name: "unread key authority", change: func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.actStatus = 503 }, code: codeSeatBindingUnavailable, exit: 1},
		{name: "missing server", change: func(p *publicRoutingPeer, _, _ ed25519.PrivateKey) { p.serverStatus = 404 }, code: codeSeatBindingMismatch, exit: 2},
		{name: "namespace names another registry", prepare: func(t *testing.T, p *publicRoutingPeer) {
			name := awid.AWIDTXTName(p.domain)
			p.resolver[name][0] += " registry=https://elsewhere.example;"
		}, code: codeSeatBindingUnavailable, exit: 1, message: "verify the hosted team's registry against its namespace"},
		{name: "recorded pin cannot be read", prepare: func(t *testing.T, p *publicRoutingPeer) {
			path, err := standinghome.ControllerMetaPath(p.home, p.domain)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("["), 0o600); err != nil {
				t.Fatal(err)
			}
		}, code: codeSeatBindingUnavailable, exit: 1, message: "read the hosted team's recorded registry"},
		{name: "recorded pin differs from binding", prepare: func(t *testing.T, p *publicRoutingPeer) {
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p.otherReads.Add(1)
				http.Error(w, "the other registry must not be read", http.StatusForbidden)
			}))
			t.Cleanup(other.Close)
			meta, err := standinghome.LoadControllerMeta(p.home, p.domain)
			if err != nil {
				t.Fatal(err)
			}
			meta.RegistryURL = other.URL
			if err := standinghome.SaveControllerMeta(p.home, p.domain, meta); err != nil {
				t.Fatal(err)
			}
		}, code: codeSeatBindingMismatch, exit: 2, message: "the hosted team's recorded registry differs from the binding"},
		{name: "bound registry without a recorded controller pin", prepare: func(t *testing.T, p *publicRoutingPeer) {
			path, err := standinghome.ControllerMetaPath(p.home, p.domain)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPublicRoutingPeer(t, tc.change)
			if tc.prepare != nil {
				tc.prepare(t, p)
			}
			if _, err := standinghome.LoadControllerKey(p.home, p.domain); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the hosted reader must hold no controller key: %v", err)
			}
			bound := p.bound()
			bound.Admission = "hosted"
			bound.AdmissionHome = ""
			facts, err := checkSeatBindingTeam(context.Background(), bound, p.resolver)
			if tc.code != "" {
				requireSeatBindingRefusal(t, err, tc.code, tc.exit)
				if tc.message != "" {
					if !strings.Contains(err.Error(), tc.message) {
						t.Fatalf("wrong hosted refusal: %v", err)
					}
					if p.actReads.Load() != 0 || p.otherReads.Load() != 0 {
						t.Fatalf("hosted refusal made authority reads: key-act%d other-registry%d", p.actReads.Load(), p.otherReads.Load())
					}
				}
				return
			}
			if err != nil || !facts.Verified || facts.TeamDIDKey != p.act.TeamDIDKey {
				t.Fatalf("hosted routing facts: %+v %v", facts, err)
			}
			bound.APIBase = "https://elsewhere.example/api"
			_, err = checkSeatBindingTeam(context.Background(), bound, p.resolver)
			requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
		})
	}
}
