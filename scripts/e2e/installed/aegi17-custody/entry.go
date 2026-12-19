// This entry is compiled into the disposable pair using the unchanged frozen
// custody protocol owner. The runtime binary has no legacy CLI dispatcher.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/awebai/aw/awconfig"
	native "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/custodypath"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/awid"
)

const version, commit, commitRepo, date = "private-custody-fixture", "", "", ""

// The ordinary pair selects the installed-unit entry at link time.
var managedCustody = "false"

type residentBinding struct {
	Home          string `json:"home"`
	Team          string `json:"team"`
	StableID      string `json:"stable_id"`
	DID           string `json:"did"`
	Address       string `json:"address"`
	CertificateID string `json:"certificate_id"`
	Registry      string `json:"registry"`
	Base          string `json:"base"`
	Socket        string `json:"socket"`
	ServiceID     string `json:"service_id,omitempty"`
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	serve := servePrivateFixture
	if managedCustody == "true" {
		serve = serveManagedCustody
	}
	if err := serve(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func servePrivateFixture(ctx context.Context) error {
	if len(os.Args) != 1 {
		return errors.New("the private custody fixture accepts only its owner binding on stdin")
	}
	binding, err := readResidentBinding(os.Stdin)
	if err != nil {
		return err
	}
	return serveResidentCustody(ctx, binding)
}

func readResidentBinding(reader io.Reader) (residentBinding, error) {
	const maxBindingBytes = 8192
	input := &io.LimitedReader{R: reader, N: maxBindingBytes + 1}
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()
	var expected residentBinding
	if err := decoder.Decode(&expected); err != nil {
		return residentBinding{}, fmt.Errorf("read private custody binding: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF || input.N == 0 {
		return residentBinding{}, errors.New("private custody needs one bounded owner binding")
	}
	return expected, nil
}

func serveResidentCustody(ctx context.Context, expected residentBinding) error {
	_, resident, err := expected.read()
	if err != nil {
		return err
	}
	socket := expected.Socket
	away, err := filepath.Rel(expected.Home, socket)
	if err != nil || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || !strings.HasPrefix(away, ".."+string(filepath.Separator)) {
		return errors.New("private custody needs a canonical runtime socket outside the resident home")
	}
	if err := validateCustodySocketPathLength(socket); err != nil {
		return err
	}
	if err := custodypath.Prepare(socket); err != nil {
		return err
	}
	listener, err := listenCustodySocket(socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	serviceID := expected.ServiceID
	if managedCustody != "true" {
		var err error
		serviceID, err = awid.GenerateUUID4()
		if err != nil {
			return err
		}
	} else if serviceID == "" {
		return errors.New("the machine unit omitted the custody service incarnation")
	}
	custody := &custodyService{
		residentHome: expected.Home, socketPath: socket, serviceID: serviceID, now: time.Now,
		identity: &awconfig.ResolvedIdentity{DID: expected.DID, StableID: expected.StableID,
			Address: expected.Address, Handle: resident.Alias},
		signingKey: resident.SigningKey, selectedTeam: expected.Team,
		replay: map[string]string{}, replayAt: map[string]time.Time{}, results: map[string]any{},
		grantStatus: expected.grantStatus,
		readinessCheck: func(ctx context.Context) (string, error) {
			client, err := expected.client(ctx)
			if err != nil {
				return "", err
			}
			return client.ProbeIdentityGrantStatus(ctx)
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(out http.ResponseWriter, req *http.Request) {
		status := custody.status(req.Context(), "running", nil)
		status.Ops = []string{"status.v1", "sign_plain_message.v1", "grant_never_ttl.v1"}
		for _, team := range status.Teams {
			if team["team_id"] == expected.Team {
				status.Teams = []map[string]any{team}
				writeJSON(out, status)
				return
			}
		}
		writeCustodyError(out, http.StatusServiceUnavailable, "custody_unavailable")
	})
	mux.HandleFunc("/sign_plain_message", custody.admitted(custody.handleSignPlainMessage))
	server := &http.Server{Handler: mux}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (b residentBinding) read() (standinghome.Home, standinghome.SignedService, error) {
	if b.Home == "" || b.Team == "" || b.StableID == "" || b.DID == "" || b.Address == "" || b.CertificateID == "" || b.Registry == "" || b.Base == "" {
		return standinghome.Home{}, standinghome.SignedService{}, errors.New("private custody needs the exact addressed resident, certificate and service binding")
	}
	home, err := standinghome.Resolve("", &b.Home)
	if err != nil {
		return standinghome.Home{}, standinghome.SignedService{}, err
	}
	resident, err := standinghome.LoadSignedService(home, b.Team)
	if err != nil {
		return standinghome.Home{}, standinghome.SignedService{}, err
	}
	if resident.Identity.DID != b.DID || resident.Identity.StableID != b.StableID || resident.Identity.Address != b.Address ||
		resident.Certificate.CertificateID != b.CertificateID || resident.Team != b.Team || resident.Base != b.Base || resident.Registry != b.Registry {
		return standinghome.Home{}, standinghome.SignedService{}, errors.New("the selected resident or installed service does not match the private custody binding")
	}
	return home, resident, nil
}

func (b residentBinding) client(ctx context.Context) (*native.Client, error) {
	home, resident, err := b.read()
	if err != nil {
		return nil, err
	}
	if err := recheckStandingTeamKey(ctx, home, &resident.Membership, resident.Registry, resident.Certificate); err != nil {
		return nil, err
	}
	resolver, err := privateStandingResolver()
	if err != nil {
		return nil, err
	}
	client, err := native.NewWithCertificate(resident.Base, resident.SigningKey, resident.Certificate)
	if err != nil {
		return nil, err
	}
	if resident.Chain != nil {
		if err := client.SetIDChain(resident.Chain); err != nil {
			return nil, err
		}
	}
	client.SetMemberStandingSource(selectedMemberStanding(home, resident, resolver))
	return client, nil
}

// The disposable installed native client uses the same loopback TXT zone.
// The standing source still checks the issuer selected by the resident's pin.
func privateStandingResolver() (awid.TXTResolver, error) {
	if managedCustody == "true" {
		return &awid.NetTXTResolver{}, nil
	}
	zone := os.Getenv("AWEB_TEST_CLIENT_ZONE")
	if zone == "" {
		return &awid.NetTXTResolver{}, nil
	}
	ip, _, err := net.SplitHostPort(zone)
	if err != nil || !net.ParseIP(ip).IsLoopback() {
		return nil, errors.New("the private standing fixture requires a loopback TXT resolver")
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", zone)
	}}
	return &awid.NetTXTResolver{Resolver: resolver}, nil
}

func (b residentBinding) grantStatus(ctx context.Context, id string) (custodyGrantStatus, error) {
	client, err := b.client(ctx)
	if err != nil {
		return custodyGrantStatus{}, err
	}
	state, err := client.IdentityGrantStatus(ctx, id)
	if err != nil {
		return custodyGrantStatus{}, err
	}
	if state.SubjectDIDAW != b.StableID || state.TeamID != b.Team || state.GrantID != id {
		return custodyGrantStatus{}, errors.New("grant status returned another resident, team or grant")
	}
	return custodyGrantStatus{Active: state.EffectiveStatus == "active", Status: state.Status,
		EffectiveStatus: state.EffectiveStatus, GrantDIDKey: state.GrantDIDKey, TeamID: state.TeamID,
		Scopes: state.Scopes, ExpiresAt: state.ExpiresAt, LastCheckedAt: state.LastCheckedAt}, nil
}
