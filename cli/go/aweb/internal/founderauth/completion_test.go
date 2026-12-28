//go:build !windows

package founderauth

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
)

// This is a completion-boundary component fixture, not a Cloud or AWID
// producer. Actual Finish/registerFounder/CreateOrganisation and strict cryptographic
// consumers read signed corpus/HTTP answers. No service-policy or installed
// journey qualification is claimed by it.
type completionPeer struct {
	p                *Profile
	options          orgcreate.Options
	chain            map[string]any
	status           map[string]any
	certificate      *awid.TeamCertificate
	record           map[string]any
	act              awid.TeamKeyActRecord
	dir, domain, pin string
	mutate           func() error
	mutated          bool
	// main, when set, makes the organisation start with a first team:
	// mainCertificate and mainAct are its.
	main            bool
	mainCertificate *awid.TeamCertificate
	mainAct         awid.TeamKeyActRecord
	// creating answers organisation_unknown until the instruction is posted;
	// instructions are the bodies posted, and lost refuses that many first.
	creating     bool
	lost         int
	instructions []string
	requests     atomic.Int32
	// asked is the registry's requests, by route.
	askedMu sync.Mutex
	asked   map[string]int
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
	f := &completionPeer{domain: "example.com", pin: "https://registry.example.test", chain: map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{vectors.Certificates["alice"].Signed}}, status: vectors.Statuses["normal"]}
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
	retainRequest(t, p, "example.com")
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
	session.Person = &Person{ID: p.ID(), Key: p.Key(), Custody: CustodySelf, Domain: "example.com"}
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
	f.record, err = awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(f.domain, f.pin, false), f.domain, f.pin, controller)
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
		f.options.MemberName = "founder"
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
		// The founding's own certificates and record are what the registry
		// holds: the founder is in the admin team and the first team under
		// their name, which is their address.
		var prepared struct {
			Admin *awid.TeamCertificate `json:"admin_certificate"`
			Main  *awid.TeamCertificate `json:"main_certificate"`
		}
		if err := json.Unmarshal(raw, &prepared); err != nil || prepared.Admin == nil || prepared.Main == nil {
			t.Fatalf("the prepared founding: %v", err)
		}
		f.main, f.record = true, state["organisation"].(map[string]any)
		f.certificate, f.act = prepared.Admin, f.teamAct(t, controller, "admin", prepared.Admin.TeamDIDKey)
		f.mainCertificate, f.mainAct = prepared.Main, f.teamAct(t, controller, "main", prepared.Main.TeamDIDKey)
		state["chain"], state["writes_started"] = f.chain, true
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
	f.requests.Add(1)
	if path := r.URL.Path; strings.HasPrefix(path, "/v1/") {
		f.askedMu.Lock()
		if f.asked == nil {
			f.asked = map[string]int{}
		}
		f.asked[r.Method+" "+path]++
		f.askedMu.Unlock()
	}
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
	certificate, act := f.certificate, f.act
	if strings.Contains(path, "/teams/main/") {
		certificate, act = f.mainCertificate, f.mainAct
	}
	switch {
	case path == "/v1/id-certificates/status":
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
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/organizations"):
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		f.instructions = append(f.instructions, string(body))
		if f.lost > 0 {
			f.lost--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		f.creating = false
		w.WriteHeader(http.StatusAccepted)
		answer = map[string]any{"domain": f.domain, "state": "creating"}
	case f.creating && strings.Contains(path, "/organizations/"):
		w.WriteHeader(http.StatusNotFound)
		answer = map[string]any{"code": "organisation_unknown"}
	case strings.HasPrefix(path, "/v1/did/"):
		answer = map[string]any{"did_aw": f.p.ID(), "current_did_key": f.p.Key()}
	case strings.HasPrefix(path, "/api/v1/cli/sessions/") && strings.Contains(path, "/organizations/"):
		coordinates := map[string]any{"domain": f.domain, "state": "active", "registry_origin": f.pin, "namespace": map[string]any{"controller_did": f.act.SignerDIDKey, "epoch": 1}, "admin_team_id": "admin:" + f.domain, "first_admin": map[string]any{"did_aw": f.p.ID()}}
		if f.main {
			coordinates["main_team"] = "main:" + f.domain
		}
		answer = coordinates
	case strings.HasPrefix(path, "/api/v1/cli/sessions/") && strings.HasSuffix(path, "/person/bind"):
		answer = map[string]any{"person": Person{ID: f.p.ID(), Key: f.p.Key(), Custody: CustodySelf, Domain: "example.com"}}
	case strings.HasPrefix(path, "/api/v1/cli/sessions/"):
		session := answerSession(f.p)
		answer = session
	case strings.HasSuffix(path, "/key-act"):
		answer = act
	case strings.HasSuffix(path, "/status"):
		answer = awid.TeamCertificateStatus{TeamID: certificate.Team, TeamDIDKey: certificate.TeamDIDKey, Status: "active"}
	case strings.HasSuffix(path, "/certificates"):
		answer = map[string]any{"certificates": []any{map[string]any{"certificate_id": certificate.CertificateID, "team_id": certificate.Team, "member_did_aw": f.p.ID(), "member_did_key": f.p.Key(), "identity_scope": "global", "alias": certificate.Alias}}, "has_more": false}
	case strings.Contains(path, "/certificates/"):
		header, err := awid.EncodeTeamCertificateHeader(certificate)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		answer = map[string]any{"certificate": header, "team_id": certificate.Team}
	case strings.HasPrefix(path, "/v1/namespaces/"+f.domain+"/addresses/"):
		answer = map[string]any{"address_id": "30000000-0000-4000-8000-000000000001", "domain": f.domain, "name": strings.TrimPrefix(path, "/v1/namespaces/"+f.domain+"/addresses/"),
			"did_aw": f.p.ID(), "current_did_key": f.p.Key(), "reachability": "public", "created_at": "2026-12-07T00:00:00Z"}
	case path == "/v1/namespaces/"+f.domain+"/teams":
		listed := []awid.RegistryTeam{{Domain: f.domain, Name: "admin", TeamDIDKey: f.certificate.TeamDIDKey, Visibility: "private"}}
		if f.main {
			listed = append(listed, awid.RegistryTeam{Domain: f.domain, Name: "main", TeamDIDKey: f.mainCertificate.TeamDIDKey, Visibility: "private"})
		}
		answer = map[string]any{"teams": listed, "has_more": false}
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
	a.Person = &Person{ID: p.ID(), Key: p.Key(), Custody: CustodySelf, Domain: "example.com"}
	return a
}

// signIn finishes the fixture's sign-in as a person whose first organisation
// issued their ID: the retained response registers, read current at the
// registry, and the sign-in ends as `aweb auth login` ends it.
func (f *completionPeer) signIn(t *testing.T) IdentityResult {
	t.Helper()
	if err := f.p.registerFounder(t.Context(), f.p.state.Response); err != nil {
		t.Fatalf("register the issued ID: %v", err)
	}
	result, err := f.p.Finish(t.Context())
	if err != nil || result.Status != "registered" || result.ID != f.p.ID() || result.Domain != "example.com" {
		t.Fatalf("the completed sign-in: %+v, %v", result, err)
	}
	return result
}

// A hosted completion asks the service once more after it installs, and
// refuses originals changed meanwhile. A self-hosted one waits for nothing
// once it has installed.
func TestCompletionRefusesOriginalsChangedWhileItWaits(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		modes := []string{"unchanged"}
		if hosted {
			modes = append(modes, "record", "chain", "membership", "certificate")
		}
		for _, mode := range modes {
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
					result, err = f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, "", false)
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
				advisory = f.signIn(t).Selection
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

// A selected person signs with what this machine retains: opening and every
// signature check it here, and ask neither the registry nor DNS. Whoever
// accepts the signature checks that the person is current. A record that
// has changed, or a command that has ended, does not sign.
func TestSelectedPersonSignsWithoutAskingTheRegistry(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		t.Run(fmt.Sprintf("hosted_%v", hosted), func(t *testing.T) {
			f := newCompletionPeerAt(t, false, true)
			if hosted {
				f.signIn(t)
			} else if result, err := orgcreate.Create(t.Context(), f.options); err != nil || result.Status != "created" {
				t.Fatalf("prepare founder original: %+v %v", result, err)
			}
			id, key, domain := f.p.ID(), f.p.Key(), f.p.state.IssuerDomain
			f.p.Close()
			f.requests.Store(0)

			person, err := OpenSelectedPerson(t.Context(), id, domain)
			if err != nil {
				t.Fatal(err)
			}
			defer person.Close()
			if person.ID != id || person.DIDKey != key || person.Domain != domain {
				t.Fatal("opening ignored the command's selected original")
			}
			payload := []byte("selected person")
			did, signature, err := person.Sign(payload, "sign with the retained original")
			public, decodeErr := awid.ExtractPublicKey(key)
			if err != nil || decodeErr != nil || did != key || !ed25519.Verify(public, payload, signature) {
				t.Fatalf("the selected person's signature: %v", err)
			}
			if asked := f.requests.Load(); asked != 0 {
				t.Fatalf("opening and signing made %d requests", asked)
			}

			record, err := awconfig.LoadHumanRecord(domain, id)
			if err != nil {
				t.Fatal(err)
			}
			original := *record
			record.CertificateID = "changed"
			if err := awconfig.SaveHumanRecord(record); err != nil {
				t.Fatal(err)
			}
			if _, signature, err := person.Sign(payload, "after the record changed"); err == nil || len(signature) != 0 {
				t.Fatalf("signed for a record that changed: %v", err)
			}
			if err := awconfig.SaveHumanRecord(&original); err != nil {
				t.Fatal(err)
			}
			person.Close()
			if _, _, err := person.Sign(payload, "after close"); err == nil {
				t.Fatal("signed after command close")
			}
		})
	}
}

// Commands that only sign as the selected person run beside one another: none
// changes the retained original, and none waits. A sign-in, which may change
// it, runs alone, and refuses or is refused meanwhile. A founder home is held
// only while a signer opens: a founding, or a command that needs the home
// alone, runs beside commands that sign.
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
				f.signIn(t)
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
			id, domain := f.p.ID(), f.p.state.IssuerDomain
			f.p.Close()
			before, err := os.Stat(original)
			if err != nil {
				t.Fatal(err)
			}

			var people []PersonSigner
			for i := range 2 {
				person, err := OpenSelectedPerson(t.Context(), id, domain)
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
			if hosted {
				if _, err := change(); err == nil {
					t.Fatal("the sign-in could be changed while commands sign with it")
				}
			} else {
				// A founder home is held only while a signer opens
				// (orgcreate.OpenFounderPerson): a command that signs for
				// hours must not keep a command that needs the home alone
				// from it. Each signer still signs afterwards, from what it
				// read, with its check of the person's record.
				lock, err := awconfig.TryLockExclusive(filepath.Join(f.options.Home, "founder.lock"))
				if err != nil {
					t.Fatalf("an open signer holds the founder home: %v", err)
				}
				_ = lock.Close()
				if _, err := change(); err != nil {
					t.Fatalf("a founding beside commands that sign: %v", err)
				}
				for i, person := range people {
					if _, _, err := person.Sign([]byte("act"), "sign after the home was used alone"); err != nil {
						t.Fatalf("signing command %d, after the home was used alone: %v", i+1, err)
					}
				}
			}
			for _, person := range people {
				person.Close()
			}
			release, err := change()
			if err != nil {
				t.Fatalf("after every signing command ended: %v", err)
			}
			if hosted {
				if person, err := OpenSelectedPerson(t.Context(), id, domain); err == nil {
					person.Close()
					t.Fatal("a command signs with a sign-in another command may be changing")
				}
			}
			release()
		})
	}
}

// withMain gives the hosted fixture's organisation a first team, with its
// creator in both teams as name.
func (f *completionPeer) withMain(t *testing.T, name string) {
	t.Helper()
	controller := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	f.main = true
	for team, seed := range map[string]byte{"admin": 13, "main": 14} {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
		certificate, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{Team: team + ":" + f.domain, MemberDIDAW: f.p.ID(), MemberDIDKey: f.p.Key(), IdentityScope: "global", Alias: name})
		if err != nil {
			t.Fatal(err)
		}
		act := f.teamAct(t, controller, team, certificate.TeamDIDKey)
		if team == "main" {
			f.mainCertificate, f.mainAct = certificate, act
		} else {
			f.certificate, f.act = certificate, act
		}
	}
	var err error
	if f.record, err = awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(f.domain, f.pin, true), f.domain, f.pin, controller); err != nil {
		t.Fatal(err)
	}
}

// teamAct is the creation of team with teamKey, signed by signer.
func (f *completionPeer) teamAct(t *testing.T, signer ed25519.PrivateKey, team, teamKey string) awid.TeamKeyActRecord {
	t.Helper()
	payload, err := awid.ControllerRequestPayload(f.pin, "POST", "/v1/namespaces/"+f.domain+"/teams", []byte(`{}`), "2026-12-07T00:00:00Z", f.domain, "create_team", map[string]any{"name": team, "team_did_key": teamKey})
	if err != nil {
		t.Fatal(err)
	}
	return awid.TeamKeyActRecord{TeamID: team + ":" + f.domain, TeamDIDKey: teamKey, SignerDIDKey: awid.ComputeDIDKey(signer.Public().(ed25519.PublicKey)), SignedPayload: base64.RawURLEncoding.EncodeToString(payload), Signature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(signer, payload))}
}

// A hosted organisation starts with a first team: its creator is in both
// teams under the name the instruction gave, every retry gives the same
// name, and the first team is the one they act in.
func TestHostedOrganisationStartsWithAFirstTeam(t *testing.T) {
	f := newCompletionPeer(t, true)
	f.p.state.Address = "Ada.Byron@mail.example"
	f.withMain(t, "ada-byron")
	f.creating, f.lost = true, 1
	create := func(name string) (orgcreate.Result, error) {
		return f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, name, false)
	}
	// The first-run analysis, J12: the name given, and what a name is.
	if _, err := f.p.CreateOrganisation(t.Context(), "Acme Co", f.options.Directory, "", false); err == nil ||
		err.Error() != `"Acme Co" cannot be an organization name. Use lowercase letters, digits and hyphens, such as acme or my-company.` {
		t.Fatalf("a name that cannot be one: %v", err)
	}
	if _, err := create(""); err == nil {
		t.Fatal("a lost answer was taken as accepted")
	}
	// Another address, or another name asked for, changes nothing already sent.
	f.p.state.Address = "other@mail.example"
	// The first-run analysis, J11.
	if _, err := create("other"); !isCode(err, "organisation_pending") || err.Error() != "acme is being set up. This can take a minute. Run the same command again to check." {
		t.Fatalf("accepted instruction: %v", err)
	}
	if len(f.instructions) != 2 || f.instructions[0] != f.instructions[1] || !strings.Contains(f.instructions[0], `"name":"ada-byron"`) {
		t.Fatalf("instructions: %q", f.instructions)
	}
	// The first-run analysis, J13.
	if _, err := create("other"); !isCode(err, "organisation_original_conflict") || err.Error() != "You are already in acme as ada-byron. Run the same command without --member-name." {
		t.Fatalf("another name than the one created: %v", err)
	}
	result, err := create("")
	if err != nil || result.Status != "created" || result.MainTeamID != "main:"+f.domain || result.MainCertificate == nil || result.MainCertificate.Alias != "ada-byron" {
		t.Fatalf("created: %+v, %v", result, err)
	}
	teams, err := awconfig.LoadTeamStateFromIdentityHome(f.dir)
	if err != nil || teams.ActiveTeam != "main:"+f.domain || teams.Membership("admin:"+f.domain) == nil || teams.Membership("main:"+f.domain) == nil {
		t.Fatalf("installed: %+v, %v", teams, err)
	}
	definition, err := os.ReadFile(filepath.Join(f.options.Directory, "aweb-org.yaml"))
	if err != nil || !strings.Contains(string(definition), "main: {souls: [aweb-agent]}") {
		t.Fatalf("definition: %q, %v", definition, err)
	}
	// The file as an aweb before 0.1.11 wrote it is this organization's too, and
	// is kept: a create may be taken up after an update.
	older := []byte("# acme\norganization: " + f.domain + "\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\nteams:\n  admin: {}\n  main: {souls: [aweb-agent]}\n")
	if err := os.WriteFile(filepath.Join(f.options.Directory, "aweb-org.yaml"), older, 0o600); err != nil {
		t.Fatal(err)
	}
	if result, err := create(""); err != nil || result.Status != "created" {
		t.Fatalf("taken up with the file of an older aweb: %+v, %v", result, err)
	}
	if kept, _ := os.ReadFile(filepath.Join(f.options.Directory, "aweb-org.yaml")); string(kept) != string(older) {
		t.Fatalf("the older file was changed: %q", kept)
	}
	// Another organization's file in the directory is kept, and the person is
	// told where to go (the first-run analysis, J14).
	other := []byte("organization: other.example\nteams:\n  admin: {}\n")
	if err := os.WriteFile(filepath.Join(f.options.Directory, "aweb-org.yaml"), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := create(""); !isCode(err, "definition_conflict") || err.Error() != "This directory already holds an aweb-org.yaml that is not the one this command writes, and it is kept as it is. Make an empty directory, go to it, and run the same command there." {
		t.Fatalf("another organization's file: %v", err)
	}
	if kept, _ := os.ReadFile(filepath.Join(f.options.Directory, "aweb-org.yaml")); string(kept) != string(other) {
		t.Fatalf("the file was changed: %q", kept)
	}
}

// The refusal of another name than the one created says the name on one line.
func TestTheNameInTheRefusalOfAnotherNameIsOneLine(t *testing.T) {
	f := newCompletionPeer(t, true)
	f.withMain(t, "ada\u2028byron")
	_, err := f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, "other", false)
	if !isCode(err, "organisation_original_conflict") || err.Error() != `You are already in acme as ada\u2028byron. Run the same command without --member-name.` {
		t.Fatalf("another name than the one created: %v", err)
	}
}

// What the service says of the first team is checked as the admin team is.
func TestHostedFirstTeamIsVerified(t *testing.T) {
	controller := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	subject := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	admin := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
	main := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{14}, 32))
	sign := func(t *testing.T, f *completionPeer, key ed25519.PrivateKey, mutate func(*awid.TeamCertificateFields)) {
		fields := awid.TeamCertificateFields{Team: "main:" + f.domain, MemberDIDAW: f.p.ID(), MemberDIDKey: f.p.Key(), IdentityScope: "global", Alias: "ada"}
		mutate(&fields)
		var err error
		if f.mainCertificate, err = awid.SignTeamCertificate(key, fields); err != nil {
			t.Fatal(err)
		}
	}
	for name, test := range map[string]struct {
		code   string
		change func(*testing.T, *completionPeer)
	}{
		"not named by the service": {"organisation_coordinates_incomplete", func(t *testing.T, f *completionPeer) {
			f.main = false
			var err error
			if f.record, err = awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(f.domain, f.pin, false), f.domain, f.pin, controller); err != nil {
				t.Fatal(err)
			}
		}},
		"absent from the record": {"organisation_record_conflict", func(t *testing.T, f *completionPeer) {
			var err error
			if f.record, err = awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(f.domain, f.pin, false), f.domain, f.pin, controller); err != nil {
				t.Fatal(err)
			}
		}},
		"another name": {"admin_membership_conflict", func(t *testing.T, f *completionPeer) {
			sign(t, f, main, func(c *awid.TeamCertificateFields) { c.Alias = "creator" })
		}},
		"the admin team's key": {"signer_roles_conflict", func(t *testing.T, f *completionPeer) {
			sign(t, f, admin, func(*awid.TeamCertificateFields) {})
			f.mainAct = f.teamAct(t, controller, "main", f.mainCertificate.TeamDIDKey)
		}},
		"the person's own key": {"signer_roles_conflict", func(t *testing.T, f *completionPeer) {
			sign(t, f, subject, func(*awid.TeamCertificateFields) {})
			f.mainAct = f.teamAct(t, controller, "main", f.mainCertificate.TeamDIDKey)
		}},
		"a certificate under another key": {"", func(t *testing.T, f *completionPeer) {
			sign(t, f, admin, func(*awid.TeamCertificateFields) {})
		}},
		"made by another than the controller": {"", func(t *testing.T, f *completionPeer) {
			f.mainAct = f.teamAct(t, subject, "main", f.mainCertificate.TeamDIDKey)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCompletionPeer(t, true)
			f.withMain(t, "ada")
			f.creating = true
			if _, err := f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, "ada", false); !isCode(err, "organisation_pending") {
				t.Fatal(err)
			}
			test.change(t, f)
			result, err := f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, "", false)
			if err == nil || result.Status == "created" || test.code != "" && !isCode(err, test.code) {
				t.Fatalf("wanted %s: %+v, %v", test.code, result, err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, "teams.yaml")); !os.IsNotExist(err) {
				t.Fatalf("a refused organisation was installed: %v", err)
			}
		})
	}
}

// Finishing an organisation reads the registry's evidence once. Self-hosted,
// it reads once to decide what is left to write, and once when all is written.
func TestFinishingAnOrganisationReadsItsEvidenceOnce(t *testing.T) {
	for _, hosted := range []bool{true, false} {
		t.Run(fmt.Sprintf("hosted_%v", hosted), func(t *testing.T) {
			f := newCompletionPeer(t, hosted)
			var result orgcreate.Result
			var err error
			if hosted {
				result, err = f.p.CreateOrganisation(t.Context(), "acme", f.options.Directory, "", false)
			} else {
				result, err = orgcreate.Create(t.Context(), f.options)
			}
			if err != nil || result.Status != "created" {
				t.Fatalf("create: %+v, %v", result, err)
			}
			total := 0
			for route, count := range f.asked {
				t.Logf("%d %s", count, route)
				total += count
				most := 2
				// The person's status and the organisation's are two questions.
				if hosted && route != "POST /v1/id-certificates/status" {
					most = 1
				}
				if count > most {
					t.Errorf("%s was asked %d times", route, count)
				}
			}
			t.Logf("%d in all", total)
		})
	}
}
