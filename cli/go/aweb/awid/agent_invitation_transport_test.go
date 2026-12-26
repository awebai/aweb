package awid

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/testcapture"
)

// These are real HTTP and signature controls for the transport component.
// The test service does not model custody, invitation storage or admission.
func TestAgentInvitationTransportTargetsBodiesAndSignatures(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	cert := testTeamCertificate(t, key, "starter")
	for _, mount := range []string{"", "/api", "/mount", "/mount/api", "/mount%20name/api"} {
		for _, op := range []AgentInvitationOperation{AgentInvitationMint, AgentInvitationInspect, AgentInvitationAccept} {
			t.Run(fmt.Sprintf("%s/%d", mount, op), func(t *testing.T) {
				var suffix string
				switch op {
				case AgentInvitationInspect:
					suffix = "/inspect"
				case AgentInvitationAccept:
					suffix = "/accept"
				}
				wantPath := strings.TrimSuffix(mount, "/api") + "/api/v1/spawn/agent-invitations" + suffix
				decodedPath, _ := url.PathUnescape(wantPath)
				var requests atomic.Int32
				var encodedToken string
				var body []byte
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					got, e := io.ReadAll(r.Body)
					if e != nil || r.Method != "POST" || r.RequestURI != wantPath || string(got) != string(body) {
						t.Errorf("wrong target or changed request: method=%s path=%s err=%v", r.Method, r.URL.Path, e)
					}
					if r.Header.Get("Cookie") != "" {
						t.Error("invitation request borrowed an ambient session cookie")
					}
					var fields map[string]any
					if json.Unmarshal(got, &fields) != nil || fields["token"] != encodedToken {
						t.Error("original encoded token not forwarded unchanged")
					}
					if op == AgentInvitationInspect {
						for _, name := range []string{"Authorization", HeaderRequestTimestamp, HeaderSignedPayload, HeaderTeamCertificate, HeaderIDChain, HeaderIdentityID} {
							if r.Header.Get(name) != "" {
								t.Errorf("inspection borrowed ambient %s", name)
							}
						}
					} else {
						hash := sha256.Sum256(got)
						claims := map[string]any{
							"body_sha256": hex.EncodeToString(hash[:]), "method": "POST",
							"path": decodedPath, "timestamp": r.Header.Get(HeaderRequestTimestamp),
						}
						// Every possession proof names the origin it was made for:
						// the server this request reached (aegm.31).
						claims["aud"] = "http://" + r.Host
						if op == AgentInvitationMint {
							claims["v"], claims["team_id"] = 2, cert.Team
							claims["path"] = wantPath
							wantCert, _ := EncodeTeamCertificateHeader(cert)
							if r.Header.Get(HeaderTeamCertificate) != wantCert || r.Header.Get(HeaderIDChain) != "retained-starter-chain" {
								t.Error("mint did not use existing member request authentication")
							}
						} else if r.Header.Get(HeaderTeamCertificate) != "" || r.Header.Get(HeaderSignedPayload) != "" || r.Header.Get(HeaderIDChain) != "" {
							t.Error("accept borrowed team or starter authentication")
						}
						canonical, e := CanonicalJSONValue(claims)
						auth := strings.Fields(r.Header.Get("Authorization"))
						if len(auth) != 3 || auth[0] != "DIDKey" || auth[1] != did || e != nil {
							t.Error("missing prepared/member signature")
						} else if signature, e := base64.RawStdEncoding.DecodeString(auth[2]); e != nil || !ed25519.Verify(pub, []byte(canonical), signature) {
							t.Error("signature does not bind actual mounted method/path/body")
						}
						if op == AgentInvitationMint && r.Header.Get(HeaderSignedPayload) != base64.RawURLEncoding.EncodeToString([]byte(canonical)) {
							t.Error("mint v2 payload differs from the actual request")
						}
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"accepted":false}`)
				}))
				defer server.Close()
				// A real versioned carrier is deliberately not re-encoded by the
				// transport. Its locator has no authority in this component.
				carrier, _ := json.Marshal(map[string]any{"v": 1, "t": "fixture-inner-bearer", "a": server.URL + mount})
				encodedToken = "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(carrier)
				body = []byte(fmt.Sprintf(" {\"token\":%q,\"subject_did_key\":%q,\"alias\":\"café <&>\",\"for_human\":null}\n", encodedToken, did))
				client, e := NewWithCertificate(server.URL+mount, key, cert)
				if e != nil {
					t.Fatal(e)
				}
				client.idChainHeader = "retained-starter-chain"
				jar, _ := cookiejar.New(nil)
				locator, _ := url.Parse(server.URL)
				jar.SetCookies(locator, []*http.Cookie{{Name: "ambient-session", Value: "fixture-session"}})
				client.httpClient.Jar = jar
				out, e := client.PostAgentInvitation(context.Background(), op, body)
				if e != nil || out.StatusCode() != 201 || string(out.Body()) != `{"accepted":false}` || requests.Load() != 1 {
					t.Fatalf("response=%v err=%v requests=%d", out, e, requests.Load())
				}
				copy := out.Body()
				copy[0] = 'x'
				if out.Body()[0] != '{' {
					t.Fatal("response body accessor exposed mutable retained bytes")
				}
			})
		}
	}
}

func TestAgentInvitationTransportNeverFollowsRedirects(t *testing.T) {
	var legacyCalls atomic.Int32
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		legacyCalls.Add(1)
		w.WriteHeader(200)
	}))
	defer legacy.Close()
	_, key, _ := ed25519.GenerateKey(nil)
	for _, op := range []AgentInvitationOperation{AgentInvitationMint, AgentInvitationInspect, AgentInvitationAccept} {
		for _, status := range []int{307, 308} {
			for _, destination := range []string{"same-origin", "other-origin"} {
				t.Run(fmt.Sprintf("%d/%d/%s", op, status, destination), func(t *testing.T) {
					var calls atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						if strings.HasSuffix(r.URL.Path, "create-invite") || strings.HasSuffix(r.URL.Path, "accept-invite") {
							legacyCalls.Add(1)
							return
						}
						target := "/api/v1/spawn/create-invite"
						if op == AgentInvitationAccept {
							target = "/api/v1/spawn/accept-invite"
						}
						if destination == "other-origin" {
							target = legacy.URL + target
						}
						w.Header().Set("Location", target)
						w.WriteHeader(status)
					}))
					defer server.Close()
					client, _ := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "starter"))
					var policyCalls atomic.Int32
					client.SetHTTPClient(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { policyCalls.Add(1); return nil }})
					out, e := client.PostAgentInvitation(context.Background(), op, []byte(`{"token":"fixture"}`))
					if e != nil || out.StatusCode() != status || calls.Load() != 1 || legacyCalls.Load() != 0 || policyCalls.Load() != 0 {
						t.Fatalf("redirect followed: response=%v err=%v calls=%d legacy=%d policy=%d", out, e, calls.Load(), legacyCalls.Load(), policyCalls.Load())
					}
				})
			}
		}
	}
}

func TestAgentInvitationTransportDoesNotReplayOrPrintSecrets(t *testing.T) {
	t.Setenv("AW_TRACE", "1")
	const secret = "aw_inv_v1_fixture-secret-do-not-print"
	_, key, _ := ed25519.GenerateKey(nil)
	for _, failure := range []string{"reflected-error", "unavailable", "superseded", "lost-result"} {
		t.Run(failure, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch failure {
				case "lost-result":
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.Close()
					return
				case "unavailable":
					w.WriteHeader(503)
				case "superseded":
					w.WriteHeader(409)
				default:
					w.WriteHeader(403)
				}
				_, _ = fmt.Fprintf(w, `{"detail":"%s","reason":"certificate_superseded"}`, secret)
			}))
			defer server.Close()
			client, _ := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "starter"))
			var out *AgentInvitationHTTPResponse
			var err error
			var printed string
			stdout := testcapture.Stdout(t, func() {
				printed = testcapture.Stderr(t, func() {
					out, err = client.PostAgentInvitation(context.Background(), AgentInvitationMint, []byte(`{"token":"`+secret+`"}`))
				})
			})
			if requests.Load() != 1 || strings.Contains(printed+stdout+fmt.Sprint(err), secret) {
				t.Fatalf("replay or leak: requests=%d", requests.Load())
			}
			if failure == "lost-result" {
				if err == nil || out != nil {
					t.Fatal("lost result reported as usable")
				}
			} else {
				if err != nil || out == nil || !strings.Contains(string(out.Body()), secret) {
					t.Fatal("bounded response not retained for closed DTO owner")
				}
				encoded, _ := json.Marshal(out)
				if strings.Contains(fmt.Sprintf("%s %v %+v %#v %q", out, out, out, out, out)+string(encoded), secret) {
					t.Fatal("normal response formatting leaked a bearer")
				}
			}
		})
	}
}

func TestAgentInvitationTransportRefusesBeforeHTTP(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	_, key, _ := ed25519.GenerateKey(nil)
	identity, _ := NewWithIdentity(server.URL, key, ComputeDIDKey(key.Public().(ed25519.PublicKey)))
	member, _ := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "starter"))
	grant, _ := NewWithGrant(server.URL, key, "fixture-grant")
	anon, _ := New(server.URL)
	for _, test := range []struct {
		name   string
		client *Client
		op     AgentInvitationOperation
		body   string
	}{
		{"nil", nil, AgentInvitationMint, `{}`},
		{"unknown-operation", member, 0, `{}`},
		{"invalid-json", member, AgentInvitationMint, `{"token":`},
		{"oversized-json", member, AgentInvitationMint, `"` + strings.Repeat("x", MaxResponseSize) + `"`},
		{"mint-without-team", identity, AgentInvitationMint, `{}`},
		{"mint-without-key", anon, AgentInvitationMint, `{}`},
		{"mint-grant", grant, AgentInvitationMint, `{}`},
		{"accept-without-key", anon, AgentInvitationAccept, `{}`},
		{"accept-grant", grant, AgentInvitationAccept, `{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := test.client.PostAgentInvitation(context.Background(), test.op, []byte(test.body)); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
	for _, base := range []string{"relative", "file:///tmp/service", server.URL + "?secret=fixture", server.URL + "#fragment", "https://name:secret@example.test"} {
		client, _ := New(base)
		if _, err := client.PostAgentInvitation(context.Background(), AgentInvitationInspect, []byte(`{}`)); err == nil {
			t.Fatal("invalid selected service accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid request made an HTTP call")
	}
}

func TestAgentInvitationTransportBoundsResponseAndCancellation(t *testing.T) {
	for _, test := range []string{"at-limit", "over-limit", "canceled", "deadline"} {
		t.Run(test, func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if test == "deadline" {
					_, _ = io.Copy(io.Discard, r.Body)
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				size := MaxResponseSize
				if test == "over-limit" {
					size++
				}
				_, _ = io.WriteString(w, strings.Repeat("x", size))
			}))
			defer server.Close()
			defer close(release)
			client, _ := New(server.URL)
			ctx := context.Background()
			if test == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			} else if test == "deadline" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			out, err := client.PostAgentInvitation(ctx, AgentInvitationInspect, []byte(`{}`))
			switch test {
			case "at-limit":
				if err != nil || len(out.Body()) != MaxResponseSize {
					t.Fatalf("exact bound refused: %v", err)
				}
			case "over-limit":
				if err == nil || out != nil {
					t.Fatal("response overflow accepted")
				}
			case "canceled":
				if !errors.Is(err, context.Canceled) || calls.Load() != 0 {
					t.Fatal("cancellation identity lost or request sent")
				}
			case "deadline":
				if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
					t.Fatal("deadline identity lost or request replayed")
				}
			}
		})
	}
}

// A hosted address invitation is minted with the inviter's existing member
// request authentication, at the organisation's member-invitations route.
func TestMemberInvitationMintIsATeamAuthenticatedPost(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert := testTeamCertificate(t, key, "starter")
	body := []byte(`{"address":"bob@example.com","team":"builders"}`)
	for _, mount := range []string{"", "/api"} {
		var seen int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen++
			got, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || r.URL.Path != "/api/v1/organisations/member-invitations" || string(got) != string(body) {
				t.Errorf("mint reached %s %s with %s", r.Method, r.URL.Path, got)
			}
			wantCert, _ := EncodeTeamCertificateHeader(cert)
			if r.Header.Get(HeaderTeamCertificate) != wantCert || r.Header.Get(HeaderIDChain) != "retained-inviter-chain" || r.Header.Get(HeaderSignedPayload) == "" {
				t.Error("the mint did not carry the inviter's member request authentication")
			}
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, `{}`)
		}))
		client, err := NewWithCertificate(server.URL+mount, key, cert)
		if err != nil {
			t.Fatal(err)
		}
		client.idChainHeader = "retained-inviter-chain"
		answer, err := client.PostAgentInvitation(context.Background(), MemberInvitationMint, body)
		server.Close()
		if err != nil || answer.StatusCode() != http.StatusOK || seen != 1 {
			t.Fatalf("mount %q: %v, %d requests", mount, err, seen)
		}
	}
}

// A leave is signed by the agent's own key alone, as its accept was, at the
// service's own route.
func TestAgentLeaveIsSignedByTheAgentsOwnKey(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"certificate_id":"c","team_id":"builders:acme.example"}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/api/v1/spawn/agent-leave" || string(got) != string(body) {
			t.Errorf("leave reached %s %s with %s", r.Method, r.URL.Path, got)
		}
		hash := sha256.Sum256(got)
		// The proof names the origin it was made for, so it cannot be replayed
		// at another service (aegm.31).
		canonical, _ := CanonicalJSONValue(map[string]any{"aud": "http://" + r.Host, "body_sha256": hex.EncodeToString(hash[:]), "method": "POST", "path": r.URL.Path, "timestamp": r.Header.Get(HeaderRequestTimestamp)})
		auth := strings.Fields(r.Header.Get("Authorization"))
		if len(auth) != 3 || auth[0] != "DIDKey" || auth[1] != ComputeDIDKey(pub) {
			t.Error("the leave is not signed by the agent's key")
		} else if signature, e := base64.RawStdEncoding.DecodeString(auth[2]); e != nil || !ed25519.Verify(pub, []byte(canonical), signature) {
			t.Error("the signature does not bind the request")
		}
		if r.Header.Get(HeaderTeamCertificate) != "" || r.Header.Get(HeaderIDChain) != "" {
			t.Error("the leave carried another authority")
		}
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"state":"pending"}`)
	}))
	defer server.Close()
	client, err := NewWithIdentity(server.URL+"/api", key, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := client.PostAgentInvitation(context.Background(), AgentLeave, body); err != nil || answer.StatusCode() != http.StatusAccepted {
		t.Fatalf("%v, %v", answer, err)
	}
}

// A person takes their own agent out of a hosted team, and has a lost
// computer's invitations taken back, as their ID alone: a certificate of the
// team would be judged, and they may have left it.
func TestAPersonsRemovalsAreSignedAsTheirIDAlone(t *testing.T) {
	for operation, path := range map[AgentInvitationOperation]string{
		AgentRemoval: "/api/v1/spawn/agent-removals", ComputerRemoval: "/api/v1/spawn/computer-removals",
	} {
		t.Run(path, func(t *testing.T) { signedAsTheIDAlone(t, operation, path) })
	}
}

func signedAsTheIDAlone(t *testing.T, operation AgentInvitationOperation, path string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did, id := ComputeDIDKey(pub), ComputeStableID(pub)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path || r.Header.Get(HeaderIdentityID) != id || r.Header.Get(HeaderTeamCertificate) != "" {
			t.Errorf("the removal reached %s as %q with certificate %q", r.URL.Path, r.Header.Get(HeaderIdentityID), r.Header.Get(HeaderTeamCertificate))
		}
		payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get(HeaderSignedPayload))
		if !strings.Contains(string(payload), `"did_aw":"`+id+`"`) {
			t.Errorf("the envelope does not name the person: %s", payload)
		}
		io.WriteString(w, `{"state":"left","certificate_id":"c"}`)
	}))
	defer server.Close()
	sign := func(payload []byte, _ string) (string, []byte, error) { return did, ed25519.Sign(key, payload), nil }
	client, err := NewWithInteractiveSigner(server.URL+"/api", did, nil, sign)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"certificate_id":"c","team_id":"builders:acme.example"}`)
	if _, err := client.PostAgentInvitation(context.Background(), operation, body); err == nil {
		t.Fatal("a removal was sent that names nobody's ID")
	}
	client.SetStableID(id)
	if answer, err := client.PostAgentInvitation(context.Background(), operation, body); err != nil || answer.StatusCode() != http.StatusOK {
		t.Fatalf("%v, %v", answer, err)
	}
}
