package awid

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// membershipRegistry serves the public certificate-status read for one
// certificate and records every request it receives.
type membershipRegistry struct {
	server     *httptest.Server
	mu         sync.Mutex
	requests   []string
	signedRead bool
	status     string
	teamDIDKey string
}

func (r *membershipRegistry) seen() ([]string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.requests...), r.signedRead
}

type membershipFixture struct {
	teamPub     ed25519.PublicKey
	teamKey     ed25519.PrivateKey
	personPub   ed25519.PublicKey
	personDIDAW string
	cert        *TeamCertificate
	header      string
	registry    *membershipRegistry
	client      *RegistryClient
	handback    MembershipHandback
	expected    ExpectedMembership
}

func newMembershipFixture(t *testing.T) *membershipFixture {
	t.Helper()
	teamPub, teamKey, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	personPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	f := &membershipFixture{teamPub: teamPub, teamKey: teamKey, personPub: personPub, personDIDAW: ComputeStableID(personPub)}
	f.cert, f.header = signMembership(t, teamKey, TeamCertificateFields{
		Team: "cohort:new.example", MemberDIDKey: ComputeDIDKey(personPub), MemberDIDAW: f.personDIDAW,
		Alias: "person", IdentityScope: IdentityModeGlobal,
	})
	f.registry = &membershipRegistry{status: "active", teamDIDKey: ComputeDIDKey(teamPub)}
	f.registry.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.registry.mu.Lock()
		f.registry.requests = append(f.registry.requests, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "" {
			f.registry.signedRead = true
		}
		status, teamDIDKey := f.registry.status, f.registry.teamDIDKey
		f.registry.mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/v1/namespaces/new.example/teams/cohort/certificates/"+f.cert.CertificateID+"/status" {
			http.NotFound(w, r)
			return
		}
		var revokedAt *string
		if status == "revoked" {
			when := "2026-12-01T00:00:00Z"
			revokedAt = &when
		}
		_ = json.NewEncoder(w).Encode(TeamCertificateStatus{TeamID: f.cert.Team, TeamDIDKey: teamDIDKey, Status: status, RevokedAt: revokedAt})
	}))
	t.Cleanup(f.registry.server.Close)
	f.client = NewAWIDRegistryClient(f.registry.server.Client(), nil)
	if err := f.client.TrustRegistryOrigin(f.registry.server.URL); err != nil {
		t.Fatal(err)
	}
	f.handback = handbackOf(f.registry.server.URL, f.cert, f.header)
	f.expected = ExpectedMembership{
		RegistryURL: f.registry.server.URL, TeamID: "cohort:new.example",
		PersonDIDAW: f.personDIDAW, PersonDIDKey: ComputeDIDKey(personPub),
	}
	return f
}

func signMembership(t *testing.T, teamKey ed25519.PrivateKey, fields TeamCertificateFields) (*TeamCertificate, string) {
	t.Helper()
	cert, err := SignTeamCertificate(teamKey, fields)
	if err != nil {
		t.Fatal(err)
	}
	header, err := EncodeTeamCertificateHeader(cert)
	if err != nil {
		t.Fatal(err)
	}
	return cert, header
}

func handbackOf(registryURL string, cert *TeamCertificate, header string) MembershipHandback {
	sum := sha256.Sum256([]byte(header))
	return MembershipHandback{
		RegistryURL: registryURL, TeamID: cert.Team, CertificateID: cert.CertificateID,
		CertificateSHA256: hex.EncodeToString(sum[:]), Certificate: header,
	}
}

// requireRefusedBeforeAnyRead asserts the handback was refused with code and
// the registry was never asked.
func requireRefusedBeforeAnyRead(t *testing.T, f *membershipFixture, err error, code MembershipHandbackCode) {
	t.Helper()
	var refusal *MembershipHandbackError
	if !errors.As(err, &refusal) || refusal.Code != code {
		t.Fatalf("got %v, want refusal %s", err, code)
	}
	if requests, _ := f.registry.seen(); len(requests) != 0 {
		t.Fatalf("registry was read before the refusal: %v", requests)
	}
}

func TestCheckMembershipHandbackAcceptsTheBoundPersonsCurrentCertificate(t *testing.T) {
	f := newMembershipFixture(t)
	cert, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	if err != nil {
		t.Fatal(err)
	}
	if cert.CertificateID != f.cert.CertificateID || cert.MemberDIDAW != f.personDIDAW {
		t.Fatalf("returned certificate %s for %s", cert.CertificateID, cert.MemberDIDAW)
	}
	requests, signed := f.registry.seen()
	want := "GET /v1/namespaces/new.example/teams/cohort/certificates/" + f.cert.CertificateID + "/status"
	if len(requests) != 1 || requests[0] != want {
		t.Fatalf("registry requests %v, want exactly %q", requests, want)
	}
	if signed {
		t.Fatal("the at-use check authenticated as someone; it must read anonymously")
	}
}

func TestCheckMembershipHandbackRefusesWithoutAnExplicitPin(t *testing.T) {
	f := newMembershipFixture(t)
	f.expected.RegistryURL = ""
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipRegistryRequired)
}

func TestCheckMembershipHandbackRefusesAHandbackFromAnotherRegistry(t *testing.T) {
	f := newMembershipFixture(t)
	f.handback.RegistryURL = "https://frozen.example"
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackMismatch)
}

func TestCheckMembershipHandbackRefusesAnotherBoundTeam(t *testing.T) {
	f := newMembershipFixture(t)
	f.expected.TeamID = "other:new.example"
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackMismatch)
}

func TestCheckMembershipHandbackRefusesACertificateForAnotherTeam(t *testing.T) {
	f := newMembershipFixture(t)
	cert, header := signMembership(t, f.teamKey, TeamCertificateFields{
		Team: "other:new.example", MemberDIDKey: f.expected.PersonDIDKey, MemberDIDAW: f.personDIDAW,
		Alias: "person", IdentityScope: IdentityModeGlobal,
	})
	handback := handbackOf(f.expected.RegistryURL, cert, header)
	handback.TeamID = f.expected.TeamID
	_, err := f.client.CheckMembershipHandback(context.Background(), handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackMismatch)
}

func TestCheckMembershipHandbackRefusesOtherSubjects(t *testing.T) {
	seatPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	machinePub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	stalePub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		fields func(f *membershipFixture) TeamCertificateFields
	}{
		{"seat", func(f *membershipFixture) TeamCertificateFields {
			return TeamCertificateFields{MemberDIDKey: ComputeDIDKey(seatPub), IdentityScope: IdentityModeLocal}
		}},
		{"machine", func(f *membershipFixture) TeamCertificateFields {
			return TeamCertificateFields{MemberDIDKey: ComputeDIDKey(machinePub), MemberDIDAW: ComputeStableID(machinePub), IdentityScope: IdentityModeGlobal}
		}},
		{"other-person", func(f *membershipFixture) TeamCertificateFields {
			return TeamCertificateFields{MemberDIDKey: ComputeDIDKey(otherPub), MemberDIDAW: ComputeStableID(otherPub), IdentityScope: IdentityModeGlobal}
		}},
		{"person-stale-key", func(f *membershipFixture) TeamCertificateFields {
			return TeamCertificateFields{MemberDIDKey: ComputeDIDKey(stalePub), MemberDIDAW: f.personDIDAW, IdentityScope: IdentityModeGlobal}
		}},
		{"person-local-scope", func(f *membershipFixture) TeamCertificateFields {
			return TeamCertificateFields{MemberDIDKey: f.expected.PersonDIDKey, MemberDIDAW: f.personDIDAW, IdentityScope: IdentityModeLocal}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture(t)
			fields := tc.fields(f)
			fields.Team, fields.Alias = f.expected.TeamID, "member"
			cert, header := signMembership(t, f.teamKey, fields)
			_, err := f.client.CheckMembershipHandback(context.Background(), handbackOf(f.expected.RegistryURL, cert, header), f.expected)
			requireRefusedBeforeAnyRead(t, f, err, MembershipMemberMismatch)
		})
	}
}

func TestCheckMembershipHandbackRefusesBytesThatDoNotMatchTheirDigest(t *testing.T) {
	f := newMembershipFixture(t)
	_, otherHeader := signMembership(t, f.teamKey, TeamCertificateFields{
		Team: f.expected.TeamID, MemberDIDKey: f.expected.PersonDIDKey, MemberDIDAW: f.personDIDAW,
		Alias: "person", IdentityScope: IdentityModeGlobal,
	})
	f.handback.Certificate = otherHeader
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackDigestMismatch)
}

func TestCheckMembershipHandbackRefusesTheMachineImportResultAsMembership(t *testing.T) {
	f := newMembershipFixture(t)
	ancestry, err := json.Marshal(map[string]string{
		"request_id": "req-1", "id": f.personDIDAW, "registration": "registered", "registered_at": "2026-12-01T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	header := base64.StdEncoding.EncodeToString(ancestry)
	handback := handbackOf(f.expected.RegistryURL, f.cert, header)
	_, err = f.client.CheckMembershipHandback(context.Background(), handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackInvalid)
}

func TestCheckMembershipHandbackRefusesARevokedCertificate(t *testing.T) {
	f := newMembershipFixture(t)
	f.registry.status = "revoked"
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	var refusal *CurrentTeamCertificateError
	if !errors.As(err, &refusal) || refusal.Code != CurrentCertificateRevoked {
		t.Fatalf("got %v, want %s", err, CurrentCertificateRevoked)
	}
}

func TestCheckMembershipHandbackRefusesACertificateUnderAReplacedTeamKey(t *testing.T) {
	f := newMembershipFixture(t)
	rotatedPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	f.registry.teamDIDKey = ComputeDIDKey(rotatedPub)
	_, err = f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	var refusal *CurrentTeamCertificateError
	if !errors.As(err, &refusal) || refusal.Code != CurrentCertificateKeyChanged {
		t.Fatalf("got %v, want %s", err, CurrentCertificateKeyChanged)
	}
}

func TestCheckMembershipHandbackRefusesAHandbackNamingAnotherTeamThanItsBytes(t *testing.T) {
	f := newMembershipFixture(t)
	f.handback.TeamID = "other:new.example"
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackMismatch)
}

func TestCheckMembershipHandbackRefusesAHandbackNamingAnotherCertificateThanItsBytes(t *testing.T) {
	f := newMembershipFixture(t)
	f.handback.CertificateID = "another-certificate"
	_, err := f.client.CheckMembershipHandback(context.Background(), f.handback, f.expected)
	requireRefusedBeforeAnyRead(t, f, err, MembershipHandbackMismatch)
}
