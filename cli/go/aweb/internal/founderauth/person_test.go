//go:build !windows

package founderauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

type dnsRecords map[string][]string

func (d dnsRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := d[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func TestRequestlessInvitationRefreshPreservesTheOriginal(t *testing.T) {
	for _, scenario := range []string{"expired", "live", "requested", "crossed"} {
		t.Run(scenario, func(t *testing.T) {
			var origin string
			posts := 0
			var invitation Invitation
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkSigned(t, r, origin)
				posts++
				if r.Method != "POST" || !strings.HasSuffix(r.URL.Path, "/person/prepare") {
					t.Errorf("unexpected refresh %s %s", r.Method, r.URL.Path)
				}
				fresh := invitation
				fresh.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
				if scenario == "crossed" {
					fresh.ID = "30000000-0000-4000-8000-000000000001"
				}
				json.NewEncoder(w).Encode(map[string]any{"invitation": fresh, "registry_origin": "https://registry.example.test"})
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client, o.Registry, o.Resolver = peer.Client(), "https://registry.example.test", dnsRecords{}
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.accept(answer(origin)); err != nil {
				t.Fatal(err)
			}
			retainRequest(t, p)
			original := append([]byte(nil), p.state.Request...)
			p.state.Invitation.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
			if scenario == "live" {
				p.state.Invitation.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
			}
			invitation = *p.state.Invitation
			if scenario != "requested" {
				p.state.Request = nil
			}
			err = p.prepareRequest(t.Context())
			if scenario == "requested" {
				if err != nil || posts != 0 || string(p.state.Request) != string(original) {
					t.Fatalf("retained request changed: posts=%d err=%v", posts, err)
				}
				return
			}
			// DNS deliberately has no authority. Refresh itself grants neither
			// a new CSR nor registration; it precedes that independent check.
			if err == nil || len(p.state.Request) != 0 {
				t.Fatal("missing independent authority reached request creation")
			}
			wantPosts := 1

			if posts != wantPosts {
				t.Fatalf("prepare calls %d, want %d", posts, wantPosts)
			}
			if p.state.Invitation.ID != invitation.ID {
				t.Fatal("refresh replaced original invitation")
			}
			if scenario == "crossed" {
				if !isCode(err, "invitation_binding_invalid") || p.state.Invitation.ExpiresAt != invitation.ExpiresAt {
					t.Fatalf("crossed refresh changed original: %v", err)
				}
			} else if scenario == "expired" && p.state.Invitation.ExpiresAt == invitation.ExpiresAt {
				t.Fatal("same-key deadline was not refreshed")
			}
		})
	}
}
func retainRequest(t *testing.T, p *Profile) {
	t.Helper()
	p.state.Invitation = &Invitation{ID: "10000000-0000-4000-8000-000000000001", Domain: p.state.IssuerDomain, Kind: "human"}
	p.state.Invitation.Parent.Kind = "namespace"
	p.state.Invitation.Parent.ID = p.state.IssuerDomain
	raw, err := awid.SignIDCertificateRequest(map[string]any{"v": 1, "type": "aweb.id-certificate-request", "request_id": "20000000-0000-4000-8000-000000000001", "operation": "issue", "id": p.state.ID, "domain": p.state.IssuerDomain, "parent": map[string]any{"kind": "namespace", "id": p.state.IssuerDomain}, "kind": "human", "subject_key": p.state.Key, "invitation_id": p.state.Invitation.ID, "old_certificate": nil}, awid.KeySigner(p.key))
	if err != nil {
		t.Fatal(err)
	}
	p.state.Request = raw
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
}
func responseBytes(t *testing.T, p *Profile, requestID string) []byte {
	t.Helper()
	pub, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	fields := map[string]any{"v": 1, "type": "aweb.id-certificate", "id": p.state.ID, "domain": p.state.IssuerDomain, "parent": map[string]any{"kind": "namespace", "id": p.state.IssuerDomain}, "kind": "human", "issuer_key": awid.ComputeDIDKey(pub), "issued_at": "2026-01-01T00:00:00Z"}
	payload, err := awid.IDCertificateSigningBytes(fields)
	if err != nil {
		t.Fatal(err)
	}
	chain := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{map[string]any{"certificate": fields, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))}}}
	raw, err := awid.EncodeIDCertificateResponse(requestID, chain)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Actual signed byte transport and private journal, with a controlled HTTP
// peer. This supplies no account/issuer policy or registered-ID E2E evidence.
func TestPersonOriginalResponseRecoversWithoutResigning(t *testing.T) {
	var origin string
	var originalRequest, originalResponse []byte
	var issued bool
	posts, gets := 0, 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := checkSigned(t, r, origin)
		if !strings.HasSuffix(r.URL.Path, "/person/issue") {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(500)
			return
		}
		if r.Method == "GET" {
			gets++
			if !issued {
				w.WriteHeader(404)
				w.Write([]byte(`{"code":"not_issued"}`))
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"response_b64url": base64.RawURLEncoding.EncodeToString(originalResponse)})
			return
		}
		if r.Method != "POST" {
			t.Error("unexpected method")
			w.WriteHeader(500)
			return
		}
		posts++
		var body struct {
			Request string `json:"request_b64url"`
		}
		json.Unmarshal(raw, &body)
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(body.Request)
		if err != nil || string(decoded) != string(originalRequest) {
			t.Error("transport changed original CSR bytes")
		}
		if _, err := awid.DecodeIDCertificateRequest(decoded); err != nil {
			t.Errorf("actual subject proof: %v", err)
		}
		issued = true
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.accept(answer(origin)); err != nil {
		t.Fatal(err)
	}
	retainRequest(t, p)
	originalRequest = append([]byte(nil), p.state.Request...)
	request, _ := p.checkRequest()
	originalResponse = responseBytes(t, p, request.RequestID())
	id, key := p.ID(), p.Key()
	if err := p.collectResponse(t.Context()); err == nil {
		t.Fatal("lost answer reported received")
	}
	p.Close()
	p, err = Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.collectResponse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if posts != 1 || gets != 2 || p.ID() != id || p.Key() != key || string(p.state.Request) != string(originalRequest) || string(p.state.Response) != string(originalResponse) {
		t.Fatal("recovery replaced the original or re-issued")
	}
	if p.state.Registered || p.state.Person != nil {
		t.Fatal("receiving bytes claimed current registration/account binding")
	}
	// Correlation is locally joined; it is not a signature over the transaction.
	changed, err := awid.DecodeIDCertificateResponse(originalResponse)
	if err != nil {
		t.Fatal(err)
	}
	crossed, err := awid.EncodeIDCertificateResponse("30000000-0000-4000-8000-000000000001", changed.Chain().Bundle())
	if err != nil {
		t.Fatal(err)
	}
	// Isolate the correlation guard from the independent exact-byte retry guard.
	p.state.Response = nil
	if err := p.acceptResponse(crossed); err == nil {
		t.Fatal("crossed request correlation accepted before an original response")
	}
	p.state.Response = append([]byte(nil), originalResponse...)
	if err := p.acceptResponse(crossed); err == nil {
		t.Fatal("crossed request correlation replaced response")
	}
	if string(p.state.Response) != string(originalResponse) {
		t.Fatal("refusal overwrote original")
	}
}

func TestReopenedProfilePreservesTheStrictOriginalChain(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	retainRequest(t, p)
	request, err := p.checkRequest()
	if err != nil {
		t.Fatal(err)
	}
	response := responseBytes(t, p, request.RequestID())
	if err := p.acceptResponse(response); err != nil {
		t.Fatal(err)
	}
	before, err := awid.EncodeIDChainHeader(p.state.Chain)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	p, err = OpenExisting(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Status, organisation creation and the selected signer read this chain
	// directly; they must not need another enroll to repair JSON number types.
	chain, err := awid.IDChainFromBundle(p.state.Chain)
	if err != nil {
		t.Fatal("reopening invalidated the retained original:", err)
	}
	after, err := awid.EncodeIDChainHeader(chain.Bundle())
	if err != nil || before != after || string(p.state.Response) != string(response) {
		t.Fatal("reopening changed the original chain/response")
	}
}
func TestHostedCustodyHomeIsExcludedBeforeKeyCreation(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	o := testOptions(t, "https://cloud.example.test")
	o.Home = filepath.Join(repo, "private-login")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	for _, name := range []string{"signing.key", "login.json", "login.lock"} {
		if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", filepath.Join("private-login", name)).Run(); err != nil {
			t.Fatalf("custody is visible to git: %s", name)
		}
	}
	before, err := os.ReadFile(filepath.Join(o.Home, "login.json"))
	if err != nil {
		t.Fatal(err)
	}
	o.Registry = "https://crossed.example.test"
	if p, err := Open(o); err == nil {
		p.Close()
		t.Fatal("reopening changed the original pin")
	}
	after, _ := os.ReadFile(filepath.Join(o.Home, "login.json"))
	if string(before) != string(after) {
		t.Fatal("crossed selection overwrote state")
	}
}

func TestOpenExistingDoesNotPrepareAnAbsentIdentity(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	if p, err := OpenExisting(o); err == nil {
		p.Close()
		t.Fatal("missing state was prepared by a read/logout operation")
	}
	if _, err := os.Stat(o.Home); !os.IsNotExist(err) {
		t.Fatalf("read operation created custody: %v", err)
	}
}

func TestAcceptedIssuancePollsTheSameRequestWithoutResubmission(t *testing.T) {
	var origin string
	var original []byte
	requested, ready := false, false
	gets, posts := 0, 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkSigned(t, r, origin)
		if r.Method == "POST" {
			posts++
			requested = true
			w.WriteHeader(202)
			w.Write([]byte(`{"state":"pending"}`))
			return
		}
		gets++
		if !requested {
			w.WriteHeader(404)
			w.Write([]byte(`{"code":"not_issued"}`))
			return
		}
		if !ready {
			w.WriteHeader(202)
			w.Write([]byte(`{"state":"pending"}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"response_b64url": base64.RawURLEncoding.EncodeToString(original)})
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.accept(answer(origin)); err != nil {
		t.Fatal(err)
	}
	retainRequest(t, p)
	request, _ := p.checkRequest()
	original = responseBytes(t, p, request.RequestID())
	for i := 0; i < 2; i++ {
		if err := p.collectResponse(t.Context()); !isCode(err, "issuance_pending") {
			t.Fatalf("accepted request not pending: %v", err)
		}
		if len(p.state.Response) != 0 || p.state.Registered {
			t.Fatal("pending acknowledgment became issuance/registration")
		}
	}
	// A new live family of the same account/key renews authorisation once,
	// without changing the signed request or treating GET as a write.
	renewed := answer(origin)
	renewed.Session.ID = "8c85ec57-f913-4ca4-9ed2-244975fe6ff1"
	before := string(p.state.Request)
	if err := p.accept(renewed); err != nil {
		t.Fatal(err)
	}
	if err := p.collectResponse(t.Context()); !isCode(err, "issuance_pending") {
		t.Fatalf("same-key pending re-authorisation: %v", err)
	}
	if string(p.state.Request) != before || p.state.IssueSession != renewed.Session.ID {
		t.Fatal("re-authorisation changed the original")
	}
	ready = true
	if err := p.collectResponse(t.Context()); err != nil {
		t.Fatal(err)
	}
	if posts != 2 || gets != 4 || string(p.state.Response) != string(original) {
		t.Fatalf("pending poll replaced the original: posts%d gets%d", posts, gets)
	}
}

// A crash may leave a durable local CSR that the issuer has never received.
// The first-presentation deadline can lapse in that interval. This is a
// client recovery control against the documented Cloud refusal/refresh seam,
// not a test of the Cloud storage or signing worker.
func TestExpiredFirstPresentationResumesTheSameLocalCSR(t *testing.T) {
	for _, mode := range []string{"expired", "crossed_refresh", "refresh_unavailable", "still_expired", "request_conflict", "transport_failure", "pending_original", "previously_accepted", "wrong_status"} {
		t.Run(mode, func(t *testing.T) {
			var origin string
			var invitation Invitation
			var original []byte
			var gets, posts, prepares atomic.Int32
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw := checkSigned(t, r, origin)
				switch {
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/person/issue"):
					gets.Add(1)
					if mode == "pending_original" {
						w.WriteHeader(202)
						w.Write([]byte(`{"state":"pending"}`))
						return
					}
					w.WriteHeader(404)
					w.Write([]byte(`{"code":"not_issued"}`))
				case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/person/prepare"):
					prepares.Add(1)
					if string(raw) != "{}" {
						t.Error("refresh changed the preparation shape")
					}
					if mode == "refresh_unavailable" {
						w.WriteHeader(503)
						w.Write([]byte(`{"code":"base_unavailable"}`))
						return
					}
					fresh := invitation
					fresh.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
					if mode == "crossed_refresh" {
						fresh.ID = "30000000-0000-4000-8000-000000000001"
					}
					json.NewEncoder(w).Encode(map[string]any{"invitation": fresh, "registry_origin": "https://registry.example.test"})
				case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/person/issue"):
					posts.Add(1)
					var body struct {
						Request string `json:"request_b64url"`
					}
					if err := json.Unmarshal(raw, &body); err != nil {
						t.Error(err)
					}
					request, err := base64.RawURLEncoding.Strict().DecodeString(body.Request)
					if err != nil || string(request) != string(original) {
						t.Error("first-presentation recovery replaced the saved CSR")
					}
					if mode == "transport_failure" {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close()
						return
					}
					if mode == "request_conflict" {
						w.WriteHeader(409)
						w.Write([]byte(`{"code":"request_conflict"}`))
						return
					}
					if posts.Load() == 1 || mode == "still_expired" {
						status := 409
						if mode == "wrong_status" {
							status = 400
						}
						w.WriteHeader(status)
						w.Write([]byte(`{"code":"invitation_expired"}`))
						return
					}
					w.WriteHeader(202)
					w.Write([]byte(`{"state":"pending"}`))
				default:
					t.Errorf("unexpected recovery request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client = peer.Client()
			o.Registry = "https://registry.example.test"
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.accept(answer(origin)); err != nil {
				t.Fatal(err)
			}
			retainRequest(t, p)
			original = append([]byte(nil), p.state.Request...)
			p.state.Invitation.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
			invitation = *p.state.Invitation
			if mode == "previously_accepted" {
				p.state.IssueSession = p.SessionID()
			}
			if err := p.save(); err != nil {
				t.Fatal(err)
			}
			p.Close()
			p, err = OpenExisting(o)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			err = p.collectResponse(t.Context())
			getCount, postCount, prepareCount := int(gets.Load()), int(posts.Load()), int(prepares.Load())
			if mode == "expired" {
				if !isCode(err, "issuance_pending") || prepareCount != 1 || postCount != 2 {
					t.Fatalf("saved-unsent CSR did not recover: prepares=%d posts=%d err=%v", prepareCount, postCount, err)
				}
			} else {
				wantPrepares, wantPosts := 1, 1
				switch mode {
				case "request_conflict", "transport_failure", "pending_original", "previously_accepted", "wrong_status":
					wantPrepares = 0
				case "still_expired":
					wantPosts = 2
				}
				if err == nil || isCode(err, "issuance_pending") || prepareCount != wantPrepares || postCount != wantPosts {
					t.Fatalf("%s recovery boundary: prepares%d posts%d err%v", mode, prepareCount, postCount, err)
				}
			}
			if getCount != 1 || string(p.state.Request) != string(original) || p.state.Invitation.ID != invitation.ID || len(p.state.Response) != 0 || p.state.Registered {
				t.Fatal("recovery replaced an original or claimed issuance/registration")
			}
		})
	}
}
