//go:build !windows

package founderauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
)

// This is a completion-boundary component fixture, not a Cloud or AWID
// producer. Actual finish/Enroll/CreateOrganisation and strict cryptographic
// consumers read signed corpus/HTTP answers. No service-policy or installed
// journey qualification is claimed by it.
type completionPeer struct {
	p                *Profile
	options          orgcreate.Options
	chain            map[string]any
	status           map[string]any
	statuses         map[string]map[string]any
	certificate      *awid.TeamCertificate
	record           map[string]any
	act              awid.TeamKeyActRecord
	dir, domain, pin string
	mutate           func() error
	mutated          bool
	// statusReads and keyReads count the reads of the person's status and key.
	statusReads, keyReads atomic.Int32
}
type completionRoute struct {
	target    *url.URL
	transport http.RoundTripper
}

func (c completionRoute) RoundTrip(r *http.Request) (*http.Response, error) {
	copy := r.Clone(r.Context())
	u := *r.URL
	copy.URL = &u
	copy.URL.Scheme = c.target.Scheme
	copy.URL.Host = c.target.Host
	return c.transport.RoundTrip(copy)
}
func newCompletionPeer(t *testing.T, hosted bool) *completionPeer {
	return newCompletionPeerAt(t, hosted, false)
}

func newCompletionPeerAt(t *testing.T, hosted, loopbackPin bool) *completionPeer {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", root)
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Certificates map[string]struct {
			Signed map[string]any `json:"signed"`
		} `json:"certificates"`
		Statuses map[string]map[string]any `json:"status_fixtures"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	controller := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	subject := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	admin := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
	t.Cleanup(func() { clear(controller); clear(subject); clear(admin) })
	f := &completionPeer{domain: "example.com", pin: "https://registry.example.test", chain: map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{vectors.Certificates["alice"].Signed}}, status: vectors.Statuses["normal"], statuses: vectors.Statuses}
	if hosted {
		f.domain = "acme.example.com"
	}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }))
	t.Cleanup(peer.Close)
	// An explicitly selected loopback pin lets provider tests use the
	// production HTTP constructor, without replacing its client or transport.
	// DNS still omits registry, so the existing selected-pin rule applies.
	if loopbackPin {
		f.pin = peer.URL
	}
	target, _ := url.Parse(peer.URL)
	client := &http.Client{Transport: completionRoute{target, http.DefaultTransport}}
	resolver := dnsRecords{"_awid.example.com": {"awid=v1; controller=" + awid.ComputeDIDKey(controller.Public().(ed25519.PublicKey)) + ";"}}
	if hosted {
		resolver["_awid."+f.domain] = resolver["_awid.example.com"]
	}
	registry := awid.NewAWIDRegistryClient(client, resolver)
	if err := registry.TrustRegistryOrigin(f.pin); err != nil {
		t.Fatal(err)
	}
	o := testOptions(t, peer.URL)
	o.Registry = f.pin
	o.IssuerDomain = "example.com"
	o.Resolver = resolver
	o.RegistryClient = registry
	o.Client = peer.Client()
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	f.p = p
	clear(p.key)
	p.key = append(ed25519.PrivateKey(nil), subject...)
	p.state.ID = awid.ComputeStableID(subject.Public().(ed25519.PublicKey))
	p.state.Key = awid.ComputeDIDKey(subject.Public().(ed25519.PublicKey))
	p.state.IssuerDomain = "example.com"
	// Keep this protected synthetic profile consistent for tests that reopen
	// it through the actual selected-person provider.
	if err := awid.SaveSigningKey(filepath.Join(p.Home(), "signing.key"), p.key); err != nil {
		t.Fatal(err)
	}
	retainRequest(t, p)
	request, err := p.checkRequest()
	if err != nil {
		t.Fatal(err)
	}
	response, err := awid.EncodeIDCertificateResponse(request.RequestID(), f.chain)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.acceptResponse(response); err != nil {
		t.Fatal(err)
	}
	session := answer(peer.URL)
	session.Person = &Person{ID: p.ID(), Key: p.Key()}
	if err := p.accept(session); err != nil {
		t.Fatal(err)
	}
	f.dir, err = personlocal.Publish(p.ID(), "example.com", p.Key(), f.pin, awconfig.HumanPathRoot, f.chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	alias := "founder"
	if hosted {
		alias = "creator"
	}
	f.certificate, err = awid.SignTeamCertificate(admin, awid.TeamCertificateFields{Team: "admin:" + f.domain, MemberDIDAW: p.ID(), MemberDIDKey: p.Key(), IdentityScope: "global", Alias: alias})
	if err != nil {
		t.Fatal(err)
	}
	f.record, err = awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(f.domain, f.pin), f.domain, f.pin, controller)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := awid.ControllerRequestPayload(f.pin, "POST", "/v1/namespaces/"+f.domain+"/teams", []byte(`{}`), "2026-12-07T00:00:00Z", f.domain, "create_team", map[string]any{"name": "admin", "team_did_key": f.certificate.TeamDIDKey})
	if err != nil {
		t.Fatal(err)
	}
	f.act = awid.TeamKeyActRecord{TeamID: f.certificate.Team, TeamDIDKey: f.certificate.TeamDIDKey, SignerDIDKey: awid.ComputeDIDKey(controller.Public().(ed25519.PublicKey)), SignedPayload: base64.RawURLEncoding.EncodeToString(payload), Signature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(controller, payload))}
	directory := filepath.Join(root, "project")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	f.options = orgcreate.Options{Domain: f.domain, Name: "acme", Home: filepath.Join(root, "founder"), Directory: directory, Registry: f.pin, Resolver: resolver, Client: registry}
	if !hosted {
		keyDir := filepath.Join(root, "keys")
		if err := os.MkdirAll(keyDir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, key := range map[string]ed25519.PrivateKey{"controller": controller, "subject": subject, "admin": admin} {
			if err := awid.SaveSigningKeyExclusive(filepath.Join(keyDir, name), key); err != nil {
				t.Fatal(err)
			}
		}
		f.options.ControllerKey = filepath.Join(keyDir, "controller")
		f.options.FounderKey = filepath.Join(keyDir, "subject")
		f.options.AdminKey = filepath.Join(keyDir, "admin")
		if _, err := orgcreate.Prepare(f.options); err != nil {
			t.Fatal(err)
		}
		journal := filepath.Join(f.options.Home, "founder.json")
		raw, err := os.ReadFile(journal)
		if err != nil {
			t.Fatal(err)
		}
		state, err := awid.DecodeJSONObject(raw)
		if err != nil {
			t.Fatal(err)
		}
		state["chain"], state["writes_started"], state["admin_certificate"], state["organisation"] = f.chain, true, f.certificate, f.record
		raw, err = json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(journal, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}
func (f *completionPeer) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	// Installation has happened, but this public response is still unchanged.
	// Mutate only the canonical local original at the completion-time wait.
	if f.mutate != nil && !f.mutated {
		if _, err := os.Stat(filepath.Join(f.dir, "teams.yaml")); err == nil {
			f.mutated = true
			if err := personmembership.Lock(f.dir, f.mutate); err != nil {
				t.Errorf("local mutation: %v", err)
				w.WriteHeader(500)
				return
			}
		}
	}
	var answer any
	path := r.URL.Path
	switch {
	case path == "/v1/id-certificates/status":
		f.statusReads.Add(1)
		var request struct {
			Domain string `json:"domain"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		if request.Domain == "example.com" {
			answer = f.status
		} else {
			status := map[string]any{}
			for key, value := range f.status {
				status[key] = value
			}
			status["domain"], status["identities"] = request.Domain, []any{}
			answer = status
		}
	case strings.HasPrefix(path, "/v1/did/"):
		f.keyReads.Add(1)
		answer = map[string]any{"did_aw": f.p.ID(), "current_did_key": f.p.Key()}
	case strings.HasPrefix(path, "/api/v1/cli/sessions/") && strings.Contains(path, "/organizations/"):
		answer = map[string]any{"domain": f.domain, "state": "active", "registry_origin": f.pin, "namespace": map[string]any{"controller_did": f.act.SignerDIDKey, "epoch": 1}, "admin_team_id": "admin:" + f.domain, "first_admin": map[string]any{"did_aw": f.p.ID()}}
	case strings.HasPrefix(path, "/api/v1/cli/sessions/") && strings.HasSuffix(path, "/person/bind"):
		answer = map[string]any{"person": Person{ID: f.p.ID(), Key: f.p.Key()}}
	case strings.HasPrefix(path, "/api/v1/cli/sessions/"):
		session := answerSession(f.p)
		answer = session
	case strings.HasSuffix(path, "/key-act"):
		answer = f.act
	case strings.HasSuffix(path, "/status"):
		answer = awid.TeamCertificateStatus{TeamID: f.certificate.Team, TeamDIDKey: f.certificate.TeamDIDKey, Status: "active"}
	case strings.HasSuffix(path, "/certificates"):
		answer = map[string]any{"certificates": []any{map[string]any{"certificate_id": f.certificate.CertificateID, "team_id": f.certificate.Team, "member_did_aw": f.p.ID(), "member_did_key": f.p.Key(), "identity_scope": "global", "alias": f.certificate.Alias}}, "has_more": false}
	case strings.Contains(path, "/certificates/"):
		header, err := awid.EncodeTeamCertificateHeader(f.certificate)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		answer = map[string]any{"certificate": header, "team_id": f.certificate.Team}
	case path == "/v1/namespaces/"+f.domain:
		answer = map[string]any{"domain": f.domain, "controller_did": f.act.SignerDIDKey, "organisation_record": f.record}
	default:
		t.Errorf("unexpected component request %s %s", r.Method, path)
		w.WriteHeader(500)
		return
	}
	if err := json.NewEncoder(w).Encode(answer); err != nil {
		t.Error(err)
	}
}
func answerSession(p *Profile) sessionAnswer {
	a := answer(p.state.Origin)
	a.Person = &Person{ID: p.ID(), Key: p.Key()}
	return a
}

func TestBothCompletionTailsRefuseChangedCanonicalOriginals(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		for _, mode := range []string{"unchanged", "record", "chain", "membership", "certificate"} {
			t.Run(fmt.Sprintf("hosted_%v/%s", hosted, mode), func(t *testing.T) {
				f := newCompletionPeer(t, hosted)
				changedPath := ""
				changedBytes := []byte(nil)
				if mode != "unchanged" {
					f.mutate = func() error {
						switch mode {
						case "record":
							rec, err := awconfig.LoadHumanRecord("example.com", f.p.ID())
							if err != nil {
								return err
							}
							rec.DIDKey = "did:key:changed"
							if err := awconfig.SaveHumanRecord(rec); err != nil {
								return err
							}
							changedPath = filepath.Join(f.dir, "identity.yaml")
						case "chain":
							changedPath = filepath.Join(f.dir, "id-chain.json")
							if err := os.WriteFile(changedPath, []byte(`{}`), 0600); err != nil {
								return err
							}
						case "membership":
							state, err := awconfig.LoadTeamStateFromIdentityHome(f.dir)
							if err != nil {
								return err
							}
							state.Membership(f.certificate.Team).RegistryURL = "https://other.example.test"
							if err := awconfig.SaveTeamStateToIdentityHome(f.dir, state); err != nil {
								return err
							}
							changedPath = filepath.Join(f.dir, "teams.yaml")
						case "certificate":
							state, err := awconfig.LoadTeamStateFromIdentityHome(f.dir)
							if err != nil {
								return err
							}
							membership := state.Membership(f.certificate.Team)
							changedPath, err = awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: f.dir}, membership.CertPath)
							if err != nil {
								return err
							}
							admin := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
							defer clear(admin)
							replacement, err := awid.SignTeamCertificate(admin, awid.TeamCertificateFields{Team: f.certificate.Team, MemberDIDAW: f.p.ID(), MemberDIDKey: f.p.Key(), IdentityScope: "global", Alias: f.certificate.Alias})
							if err != nil {
								return err
							}
							raw, err := awid.EncodeTeamCertificateFile(replacement)
							if err != nil {
								return err
							}
							if err := os.WriteFile(changedPath, raw, 0600); err != nil {
								return err
							}
						}
						var err error
						changedBytes, err = os.ReadFile(changedPath)
						return err
					}
				}
				var result orgcreate.Result
				var err error
				if hosted {
					result, err = f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, false)
				} else {
					result, err = orgcreate.Create(t.Context(), f.options)
				}
				if mode == "unchanged" {
					if err != nil || result.Status != "created" {
						t.Fatalf("unchanged completion: %+v %v", result, err)
					}
				} else {
					if !f.mutated {
						t.Fatal("did not reach the post-install wait")
					}
					if err == nil {
						t.Fatal("completion accepted a changed canonical original")
					}
					after, e := os.ReadFile(changedPath)
					if e != nil || !bytes.Equal(after, changedBytes) {
						t.Fatal("completion repaired the changed original")
					}
				}
			})
		}
	}
}

func TestCompletedFounderAndLoginKeepTheOtherSelectedPerson(t *testing.T) {
	for _, login := range []bool{false, true} {
		t.Run(fmt.Sprintf("login_%v", login), func(t *testing.T) {
			f := newCompletionPeer(t, false)
			other := personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:retained", Domain: "other.example", Registry: f.pin, Home: filepath.Join(f.p.Home(), "other")}
			if err := personlocal.Select(other); err != nil {
				t.Fatal(err)
			}
			var advisory *personlocal.SelectionAdvisory
			if login {
				result, err := f.p.Enroll(t.Context())
				if err != nil || result.Status != "registered" {
					t.Fatalf("completed login: %+v %v", result, err)
				}
				advisory = result.Selection
			} else {
				result, err := orgcreate.Create(t.Context(), f.options)
				if err != nil || result.Status != "created" {
					t.Fatalf("completed founding: %+v %v", result, err)
				}
				advisory = result.Selection
			}
			if advisory == nil || advisory.Status != "retained_other" || advisory.ID != other.ID || advisory.Domain != other.Domain || !strings.Contains(advisory.Message, "aweb auth select") {
				t.Fatalf("missing retained selection advisory: %+v", advisory)
			}
			selected, err := personlocal.Selected()
			if err != nil || selected != other {
				t.Fatal("completion replaced the selected person")
			}
		})
	}
}

// The command's DNS source must reach both current-identity providers and
// every later signature. The HTTP peer supplies unchanged signed corpus
// authority; a later DNS refusal still denies signing with those same bytes.
type selectedDNS struct {
	base        awid.TXTResolver
	calls       int
	unavailable bool
}

func (d *selectedDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	d.calls++
	if d.unavailable {
		return nil, &net.DNSError{IsNotFound: true}
	}
	return d.base.LookupTXT(ctx, name)
}
func TestSelectedPersonUsesTheCommandResolverForOpenAndEverySignature(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprintf("hosted_%v", hosted), func(t *testing.T) {
			f := newCompletionPeerAt(t, false, true)
			if hosted {
				if result, err := f.p.Enroll(t.Context()); err != nil || result.Status != "registered" {
					t.Fatalf("prepare hosted original: %+v %v", result, err)
				}
			} else {
				if result, err := orgcreate.Create(t.Context(), f.options); err != nil || result.Status != "created" {
					t.Fatalf("prepare founder original: %+v %v", result, err)
				}
			}
			id, key, domain := f.p.ID(), f.p.Key(), f.p.state.IssuerDomain
			resolver := &selectedDNS{base: f.p.options.Resolver}
			f.p.Close()
			person, err := OpenSelectedPerson(t.Context(), id, domain, resolver)
			if err != nil {
				t.Fatalf("open with the command resolver: %v", err)
			}
			defer person.Close()
			if resolver.calls == 0 || person.ID != id || person.DIDKey != key || person.Domain != domain {
				t.Fatal("opening ignored the command's selected original or DNS source")
			}
			before := resolver.calls
			payload := []byte("selected-person resolver control")
			did, signature, err := person.Sign(payload, "verify the selected-person DNS seam")
			public, decodeErr := awid.ExtractPublicKey(key)
			if err != nil || decodeErr != nil || did != key || !ed25519.Verify(public, payload, signature) || resolver.calls <= before {
				t.Fatalf("signature did not recheck through the command resolver: %v", err)
			}
			resolver.unavailable = true
			if _, signature, err := person.Sign(payload, "refuse after DNS evidence disappears"); err == nil || len(signature) != 0 {
				t.Fatalf("signed after DNS refusal: %v", err)
			}
			person.Close()
			if _, _, err := person.Sign(payload, "after close"); err == nil {
				t.Fatal("signed after command close")
			}
		})
	}
}

// One command reads its person's registry status once, however many times
// they sign, while that answer is at most 60 seconds old. Past that it reads
// again, so a person revoked or rotated meanwhile no longer signs.
func TestSelectedPersonSignaturesShareOneStatusForSixtySeconds(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		for _, change := range []string{"none", "alice-revoked-now", "alice-rotated"} {
			t.Run(fmt.Sprintf("hosted_%v/%s", hosted, change), func(t *testing.T) {
				f := newCompletionPeerAt(t, false, true)
				if hosted {
					if _, err := f.p.Enroll(t.Context()); err != nil {
						t.Fatal(err)
					}
				} else if _, err := orgcreate.Create(t.Context(), f.options); err != nil {
					t.Fatal(err)
				}
				id, domain, resolver := f.p.ID(), f.p.state.IssuerDomain, f.p.options.Resolver
				f.p.Close()
				f.statusReads.Store(0)
				f.keyReads.Store(0)
				person, err := OpenSelectedPerson(t.Context(), id, domain, resolver)
				if err != nil {
					t.Fatal(err)
				}
				defer person.Close()
				opened := time.Now().Unix()
				sign := func() error {
					_, _, err := person.Sign([]byte("act"), "share the command's status")
					return err
				}
				for range 3 {
					if err := sign(); err != nil {
						t.Fatal(err)
					}
				}
				if status, keys := f.statusReads.Load(), f.keyReads.Load(); status != 1 || keys != 0 {
					t.Fatalf("one open and three signatures read the status %d times and the key %d times, want 1 and 0", status, keys)
				}

				if change != "none" {
					f.status = f.statuses[change]
				}
				if person.Status == nil {
					t.Fatal("the command shares no status")
				}
				person.Status.Now = func() int64 { return opened + 62 }
				err = sign()
				if reads := f.statusReads.Load(); reads != 2 {
					t.Fatalf("a signature past 60 seconds left %d status reads, want 2", reads)
				}
				if (err == nil) != (change == "none") {
					t.Fatalf("%s, signed past 60 seconds: %v", change, err)
				}
			})
		}
	}
}

// Commands that only sign as the selected person run beside one another: none
// changes the retained original, and none waits. A sign-in or a founding,
// which may change it, runs alone, and refuses or is refused meanwhile.
func TestCommandsThatOnlySignShareTheSelectedPerson(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprintf("hosted_%v", hosted), func(t *testing.T) {
			f := newCompletionPeerAt(t, false, true)
			options := f.p.options
			change := func() (func(), error) {
				_, err := orgcreate.Create(t.Context(), f.options)
				return func() {}, err
			}
			original := filepath.Join(f.options.Home, "founder.json")
			if hosted {
				if _, err := f.p.Enroll(t.Context()); err != nil {
					t.Fatal(err)
				}
				change = func() (func(), error) {
					p, err := OpenExisting(options)
					if err != nil {
						return nil, err
					}
					return p.Close, nil
				}
				original = filepath.Join(options.Home, "login.json")
			} else if _, err := orgcreate.Create(t.Context(), f.options); err != nil {
				t.Fatal(err)
			}
			id, domain, resolver := f.p.ID(), f.p.state.IssuerDomain, options.Resolver
			f.p.Close()
			before, err := os.Stat(original)
			if err != nil {
				t.Fatal(err)
			}

			var people []PersonSigner
			for i := range 2 {
				person, err := OpenSelectedPerson(t.Context(), id, domain, resolver)
				if err != nil {
					t.Fatalf("signing command %d: %v", i+1, err)
				}
				defer person.Close()
				people = append(people, person)
			}
			for i, person := range people {
				if _, _, err := person.Sign([]byte("act"), "sign beside another command"); err != nil {
					t.Fatalf("signing command %d: %v", i+1, err)
				}
			}
			if after, err := os.Stat(original); err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
				t.Fatalf("a signing command rewrote the retained original: %v", err)
			}
			if _, err := change(); err == nil {
				t.Fatal("the original could be changed while commands sign with it")
			}
			for _, person := range people {
				person.Close()
			}
			release, err := change()
			if err != nil {
				t.Fatalf("after every signing command ended: %v", err)
			}
			if hosted {
				if person, err := OpenSelectedPerson(t.Context(), id, domain, resolver); err == nil {
					person.Close()
					t.Fatal("a command signs with a sign-in another command may be changing")
				}
			}
			release()
		})
	}
}

// Closing a command while its provider waits for public evidence must not
// let that pending callback resume with a cleared key. This uses the actual
// providers and signed corpus; only the public DNS read is paused.
type closingDNS struct {
	base    awid.TXTResolver
	wait    atomic.Bool
	once    sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func (d *closingDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if d.wait.Load() {
		d.once.Do(func() { close(d.entered) })
		select {
		case <-d.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return d.base.LookupTXT(ctx, name)
}
func TestSelectedPersonClosedDuringCurrentEvidenceDoesNotSign(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprintf("hosted_%v", hosted), func(t *testing.T) {
			f := newCompletionPeerAt(t, false, true)
			if hosted {
				if _, err := f.p.Enroll(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := orgcreate.Create(t.Context(), f.options); err != nil {
					t.Fatal(err)
				}
			}
			id, domain := f.p.ID(), f.p.state.IssuerDomain
			resolver := &closingDNS{base: f.p.options.Resolver, entered: make(chan struct{}), resume: make(chan struct{})}
			f.p.Close()
			person, err := OpenSelectedPerson(t.Context(), id, domain, resolver)
			if err != nil {
				t.Fatal(err)
			}
			defer person.Close()
			resolver.wait.Store(true)
			type signed struct {
				did       string
				signature []byte
				err       error
			}
			done := make(chan signed, 1)
			go func() {
				did, signature, err := person.Sign([]byte("act"), "wait for current evidence")
				done <- signed{did, signature, err}
			}()
			select {
			case <-resolver.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("signature did not reach the public evidence wait")
			}
			closed := make(chan struct{})
			go func() { person.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				close(resolver.resume)
				t.Fatal("Close waited for public evidence")
			}
			close(resolver.resume)
			select {
			case result := <-done:
				if result.err == nil || !strings.Contains(result.err.Error(), "command has ended") || result.did != "" || len(result.signature) != 0 {
					t.Fatalf("closed command returned a signature: did=%s bytes=%d err=%v", result.did, len(result.signature), result.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("closing a pending signer did not finish")
			}
		})
	}
}
