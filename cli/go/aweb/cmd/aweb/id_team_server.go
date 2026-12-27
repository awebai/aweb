package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The team's binding to its service, in the standing contract's
// team_register, team_set_server and team_show_server. register is aw's id
// team register (cli/go/cmd/aw/id_team.go executeTeamRegisterWithTarget at
// 8a93651be7), and set-server and show-server are aw's
// (cli/go/cmd/aw/id_team_server.go), on the home. register and set-server
// run in the team controller's home: the one that created the team with
// `aweb id team create`, so holds its team key and the namespace
// controller's pin, checked against the namespace's _awid record before any
// registry request. show-server runs in any home, and reports the record as
// team connect verifies it (readTeamServer).

// teamServiceResolver is the DNS resolver the team service commands and the
// seat-binding preflight read _awid records with.
var teamServiceResolver awid.TXTResolver = &awid.NetTXTResolver{}

type teamRegisterOutput struct {
	Status        string          `json:"status"`
	AWIDTeamID    string          `json:"awid_team_id"`
	ServiceURL    string          `json:"service_url"`
	DryRun        bool            `json:"dry_run"`
	Timestamp     string          `json:"timestamp"`
	ControllerDID string          `json:"controller_did"`
	NextSteps     json.RawMessage `json:"next_steps,omitempty"`
}

type teamServerOutput struct {
	Status      string `json:"status"`
	TeamID      string `json:"team_id"`
	ServerURL   string `json:"server_url"`
	Audience    string `json:"audience"`
	IssuedAt    string `json:"issued_at"`
	TeamDIDKey  string `json:"team_did_key"`
	RegistryURL string `json:"registry_url"`
}

func newTeamRegisterCmd() *cobra.Command {
	var service, founderHome string
	cmd := &cobra.Command{
		Use:   "register",
		Short: "Register the team with its service, signed by the team key this home holds",
		Long: "Register the team --team names (canonical team id) with the aweb service at\n" +
			"--service, the service's API base with its mount (for example\n" +
			"https://example.com/api, or https://example.com for a service served at its\n" +
			"origin's root), as set-server and team connect name it. The request is\n" +
			"signed, naming the service's public origin, with the team key this home\n" +
			"holds, which must be the key the team's registry pins.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := commandTeamAuthority(cmd, founderHome)
			if err != nil {
				return err
			}
			out, err := registerTeamWithService(cmd.Context(), selectedTeam(cmd), service, teamServiceResolver, source)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamRegister)
		},
	}
	cmd.Flags().StringVar(&service, "service", "", "The service's API base, with its mount")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Sign with the team key an own-domain founding's home keeps")
	return cmd
}

func newTeamSetServerCmd() *cobra.Command {
	var namespace, url, founderHome string
	cmd := &cobra.Command{
		Use:   "set-server",
		Short: "Publish the team's service at its registry, signed by the team key this home holds",
		Long: "Publish the aweb.team-server/1 record of team --team in --namespace naming\n" +
			"--url, the service's API base with its mount (for example\n" +
			"https://example.com/api), signed by the team key this home holds. Members\n" +
			"connect only to the base it names. The record must be newer than the\n" +
			"published one.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			source, err := commandTeamAuthority(cmd, founderHome)
			if err != nil {
				return err
			}
			out, err := setTeamServer(cmd.Context(), selectedTeam(cmd), namespace, url, teamServiceResolver, source)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamServer)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "", "Namespace domain whose controller this home holds")
	cmd.Flags().StringVar(&url, "url", "", "The service's API base, mount included")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Sign with the team key an own-domain founding's home keeps")
	return cmd
}

func newTeamShowServerCmd() *cobra.Command {
	var namespace, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "show-server",
		Short: "Show the team's published service, verified against the team's current key",
		Long: "Show the team's published service, verified against the team's current key.\n\n" +
			"With --human DID --human-domain D, the self-held person on this machine reads\n" +
			"the record as a member of the team, at the registry their membership pins.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if personRequested(cmd) {
				person, err := selectPerson(cmd, human, humanDomain)
				if err != nil {
					return err
				}
				out, err := executePersonTeamShowServer(cmd.Context(), person, selectedTeam(cmd), namespace, teamServiceResolver)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamServer)
			}
			home, err := inspectingHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamShowServer(cmd.Context(), home, selectedTeam(cmd), namespace, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamServer)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "", "Namespace domain")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

// controlledTeam is a team of a namespace whose controller this home holds,
// at the controller's pin.
type controlledTeam struct {
	domain   string
	name     string
	teamID   string
	pin      string
	registry *awid.RegistryClient
}

// teamName is a --team that names a team, refused when it is a canonical
// team id.
func teamName(value string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(value))
	if name == "" {
		return "", usage("--team is required")
	}
	if strings.ContainsAny(name, "/:") {
		return "", usage("--team must be a team name, not a full team id")
	}
	return name, nil
}

// selectControlledTeam is the team and its registry: the pin of the
// namespace controller this home holds, which the namespace's _awid record
// must allow, checked before any registry request.
func selectControlledTeam(ctx context.Context, home standinghome.Home, resolver awid.TXTResolver, domain, name string) (controlledTeam, error) {
	pin, err := idCreatePin(home, domain, "")
	if err != nil {
		return controlledTeam{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return controlledTeam{}, err
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return controlledTeam{}, err
	}
	return controlledTeam{domain: domain, name: name, teamID: awid.BuildTeamID(domain, name), pin: pin, registry: registry}, nil
}

// pinnedTeamKey is the team key this home holds, refused unless the
// registry pins exactly that key. A private team's refusal of a read the
// team key signs is a refusal of that key.
func pinnedTeamKey(ctx context.Context, home standinghome.Home, team controlledTeam) (ed25519.PrivateKey, error) {
	key, err := standinghome.LoadTeamKey(home.Root, team.domain, team.name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refuse("team_key_missing", "this home holds no team key for %s; only the home that created the team with `aweb id team create` signs for it", team.teamID)
	}
	if err != nil {
		return nil, err
	}
	if err := checkPinnedTeamKey(ctx, team, key); err != nil {
		return nil, err
	}
	return key, nil
}

// checkPinnedTeamKey refuses key unless the team's registry pins exactly it.
// A private team's refusal of a read the key signs is a refusal of the key.
func checkPinnedTeamKey(ctx context.Context, team controlledTeam, key ed25519.PrivateKey) error {
	keyDID := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	current, err := team.registry.GetTeam(ctx, team.pin, team.domain, team.name, key)
	if awid.IsTeamPrivateError(err) {
		return fmt.Errorf("this home's team key %s is not the team key the registry pins for %s: the registry refused the read it signed", keyDID, team.teamID)
	}
	if err != nil {
		return fmt.Errorf("load AWID team %s: %w", team.teamID, err)
	}
	if pinned := strings.TrimSpace(current.TeamDIDKey); pinned != keyDID {
		return fmt.Errorf("this home's team key %s is not the team key the registry pins for %s (%s)", keyDID, team.teamID, pinned)
	}
	return nil
}

// teamAuthority is a team's controller authority for one command: the team
// and its registry, the team key the registry pins, the team read that key
// signs, and the close that releases what was opened.
type teamAuthority struct {
	team  controlledTeam
	key   ed25519.PrivateKey
	read  teamRead
	close func()
}

// teamAuthoritySource opens the authority of domain/name for one command.
type teamAuthoritySource func(ctx context.Context, domain, name string) (teamAuthority, error)

// homeTeamAuthority is the standing home's authority: the team key it holds,
// at the pin of the namespace controller it holds (selectControlledTeam,
// pinnedTeamKey), with the home's own team read.
func homeTeamAuthority(home standinghome.Home, resolver awid.TXTResolver) teamAuthoritySource {
	return func(ctx context.Context, domain, name string) (teamAuthority, error) {
		team, err := selectControlledTeam(ctx, home, resolver, domain, name)
		if err != nil {
			return teamAuthority{}, err
		}
		key, err := pinnedTeamKey(ctx, home, team)
		if err != nil {
			return teamAuthority{}, err
		}
		return teamAuthority{team: team, key: key, read: homeTeamRead(home, domain, name, team.teamID), close: func() {}}, nil
	}
}

// founderHomeWait is how long a command that needs a founder home alone waits
// for the runs that hold it, and founderHomePoll is how often it asks again.
// A person's signer holds the home only while it opens, shared
// (orgcreate.OpenFounderPerson), and another team command holds it for its
// few registry requests; one try would refuse a command that met either. The
// wait is half of what a guarded admission's live read may decide for
// (seatEvidenceLive), so an admission that waited can still sign. The poll is
// short, so that a gap between two of a person's reads is not missed.
var (
	founderHomeWait = 15 * time.Second
	founderHomePoll = 20 * time.Millisecond
	// whenFounderHomeHeld is called at each try that finds the home, or a
	// person's custody (openPersonCustody), held; set by tests.
	whenFounderHomeHeld func()
)

// aloneInFounderHome is open's answer once the founder home is free: while
// another run holds it (orgcreate's founding_in_progress), open is asked
// again, until founderHomeWait has passed or ctx ends. The refusal is then
// open's own. Nothing is kept between two tries: open takes the home's lock
// with one try and holds nothing when that fails.
func aloneInFounderHome[T any](ctx context.Context, open func() (T, error)) (T, error) {
	return whileHeld(ctx, foundingInProgress, open)
}

// foundingInProgress reports whether err is a founder home that another run
// holds (orgcreate's founding_in_progress).
func foundingInProgress(err error) bool {
	var refused *orgcreate.Error
	return errors.As(err, &refused) && refused.Code == "founding_in_progress"
}

// whileHeld is open's answer once what it opens is free: while held says that
// another run holds it, open is asked again every founderHomePoll, until
// founderHomeWait has passed or ctx ends. The refusal is then open's own.
func whileHeld[T any](ctx context.Context, held func(error) bool, open func() (T, error)) (T, error) {
	deadline := time.Now().Add(founderHomeWait)
	for {
		opened, err := open()
		if err == nil || !held(err) {
			return opened, err
		}
		if whenFounderHomeHeld != nil {
			whenFounderHomeHeld()
		}
		if !time.Now().Before(deadline) {
			return opened, err
		}
		select {
		case <-ctx.Done():
			return opened, err
		case <-time.After(founderHomePoll):
		}
	}
}

// founderTeamAuthority is an own-domain founding's authority over its admin
// team and the teams its home created (orgcreate.OpenFounderTeamAuthority):
// the team key its founder home keeps, never the controller or the founder's
// own key, at the founding's pinned registry, which the team namespace's
// _awid record must allow and which must pin that key, as a team read the
// key signs shows, before any certificate, registration or server record is
// signed for the team. Nothing is copied into a standing home; close wipes
// the key and releases the founder lock. A home another run holds is waited
// for (aloneInFounderHome).
func founderTeamAuthority(home string, resolver awid.TXTResolver) teamAuthoritySource {
	return func(ctx context.Context, domain, name string) (teamAuthority, error) {
		opened, err := aloneInFounderHome(ctx, func() (orgcreate.FounderTeamAuthority, error) {
			return orgcreate.OpenFounderTeamAuthority(home, awid.BuildTeamID(domain, name))
		})
		if err != nil {
			return teamAuthority{}, err
		}
		fail := func(err error) (teamAuthority, error) { opened.Close(); return teamAuthority{}, err }
		if _, err := registrysel.CheckPin(ctx, resolver, domain, opened.Registry); err != nil {
			return fail(err)
		}
		registry, err := registrysel.Client(resolver, opened.Registry)
		if err != nil {
			return fail(err)
		}
		team := controlledTeam{domain: domain, name: name, teamID: opened.TeamID, pin: opened.Registry, registry: registry}
		if err := checkPinnedTeamKey(ctx, team, opened.Key); err != nil {
			return fail(err)
		}
		key := opened.Key
		read := func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error) {
			return client.GetTeam(ctx, pin, domain, name, key)
		}
		return teamAuthority{team: team, key: key, read: read, close: opened.Close}, nil
	}
}

// commandTeamAuthority is the authority a team-service command signs with:
// --founder-home's founding, alone, or else the selected standing home.
func commandTeamAuthority(cmd *cobra.Command, founderHome string) (teamAuthoritySource, error) {
	if cmd.Flags().Changed("founder-home") {
		if err := founderHomeSelection(cmd); err != nil {
			return nil, err
		}
		return founderTeamAuthority(founderHome, teamServiceResolver), nil
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return nil, err
	}
	return homeTeamAuthority(home, teamServiceResolver), nil
}

// executeTeamRegister registers teamID with the service at service, its API
// base, as aw signs the registration: the canonical team_service_register
// payload naming the base's origin, under the pinned team key, posted to the
// base's /v1/teams/service-register. The answer reports the signed request;
// the service supplies only its outcome.
func executeTeamRegister(ctx context.Context, home standinghome.Home, teamID, service string, resolver awid.TXTResolver) (teamRegisterOutput, error) {
	return registerTeamWithService(ctx, teamID, service, resolver, homeTeamAuthority(home, resolver))
}

// registerTeamWithService is executeTeamRegister with the team's authority from
// source.
func registerTeamWithService(ctx context.Context, teamID, service string, resolver awid.TXTResolver, source teamAuthoritySource) (teamRegisterOutput, error) {
	if strings.TrimSpace(teamID) == "" {
		return teamRegisterOutput{}, usage("--team is required")
	}
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return teamRegisterOutput{}, usage("--team: %v", err)
	}
	if strings.TrimSpace(service) == "" {
		return teamRegisterOutput{}, usage("--service is required")
	}
	// The base's origin is its audience: scheme, host and non-default port.
	base, origin, err := awid.CanonicalTeamServerURL(strings.TrimSpace(service))
	if err != nil {
		return teamRegisterOutput{}, usage("--service: %v", err)
	}
	authority, err := source(ctx, awconfig.NormalizeDomain(domain), name)
	if err != nil {
		return teamRegisterOutput{}, err
	}
	defer authority.close()
	team, key := authority.team, authority.key
	timestamp := time.Now().UTC().Format(time.RFC3339)
	canonical, err := awid.CanonicalJSONValue(map[string]any{
		"operation":    "team_service_register",
		"awid_team_id": team.teamID,
		"service_url":  origin,
		"dry_run":      false,
		"timestamp":    timestamp,
	})
	if err != nil {
		return teamRegisterOutput{}, err
	}
	body, err := json.Marshal(map[string]any{
		"awid_team_id":         team.teamID,
		"service_url":          origin,
		"dry_run":              false,
		"timestamp":            timestamp,
		"controller_signature": signaturewire.SignStd(key, []byte(canonical)),
	})
	if err != nil {
		return teamRegisterOutput{}, err
	}
	var answer struct {
		Status    string          `json:"status"`
		NextSteps json.RawMessage `json:"next_steps"`
	}
	if err := postToService(ctx, "service register", base, "/v1/teams/service-register", body, &answer); err != nil {
		return teamRegisterOutput{}, err
	}
	out := teamRegisterOutput{
		Status:        firstNonEmpty(strings.TrimSpace(answer.Status), "registered"),
		AWIDTeamID:    team.teamID,
		ServiceURL:    origin,
		Timestamp:     timestamp,
		ControllerDID: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)),
	}
	if trimmed := bytes.TrimSpace(answer.NextSteps); len(trimmed) > 0 && trimmed[0] == '[' {
		out.NextSteps = trimmed
	}
	return out, nil
}

// postToService posts body to path of the service at base, for what: a
// refusal is the service's answer, its open code kept as the error's code.
func postToService(ctx context.Context, what, base, path string, body []byte, out any) error {
	return postToServiceWithin(ctx, awid.APITimeout(), what, base, path, body, out)
}

// postToServiceWithin is postToService with within as the bound of the whole
// call.
func postToServiceWithin(ctx context.Context, within time.Duration, what, base, path string, body []byte, out any) error {
	return postToServiceBy(ctx, onceClient(within), what, base, path, body, out)
}

const (
	// heldCallLimit bounds a call that a service may hold open while nothing
	// waits for this computer.
	heldCallLimit = 75 * time.Second
	// heldCallSilence is how long the connection of those calls may be silent
	// before it is asked for a sign of life, and how long that may take.
	heldCallSilence = 15 * time.Second
)

// heldCalls is the client of those calls. A computer makes one after the other
// for as long as it is on, so they share one client, which keeps its connection
// between two: the soonest that the next begins is keyHolderAsks after the one
// before, and a server closes a connection that was idle for 5 seconds.
var heldCalls = sync.OnceValue(func() *http.Client { return newHeldCalls(heldCallLimit, heldCallSilence) })

// newHeldCalls is a client whose calls may each take limit. A computer's sleep
// or a change of its network can leave the connection dead with neither side
// told, and calls that overlap never let it be idle: one that gives no sign of
// life after silence is given up, and the next call makes another.
func newHeldCalls(limit, silence time.Duration) *http.Client {
	transport := awid.NewAPITransport()
	transport.ResponseHeaderTimeout = limit
	transport.IdleConnTimeout = keyHolderAsks + time.Second
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: silence, PingTimeout: silence}
	return &http.Client{Timeout: limit, Transport: transport}
}

// postToServiceHeld is postToService for a call that the service may hold open.
func postToServiceHeld(ctx context.Context, what, base, path string, body []byte, out any) error {
	return postToServiceBy(ctx, heldCalls(), what, base, path, body, out)
}

func postToServiceBy(ctx context.Context, client *http.Client, what, base, path string, body []byte, out any) error {
	return postJSON(ctx, client, what, base+path, body, out, func(client *http.Client, req *http.Request) (*http.Response, error) {
		return awid.DoServerRequest(client, req, base)
	})
}

// onceClient is the client of one call, the whole of it within within.
func onceClient(within time.Duration) *http.Client {
	return &http.Client{Timeout: within, Transport: awid.NewAPITransport()}
}

// postJSON posts body to url by send with client, for what: a refusal is the
// answer's, its open code kept as the error's code.
func postJSON(ctx context.Context, client *http.Client, what, url string, body []byte, out any, send func(*http.Client, *http.Request) (*http.Response, error)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := send(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limit := int64(awid.MaxResponseSize)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		limit = awid.MaxErrorResponseSize
	}
	data, err := awid.ReadAllBounded(resp.Body, limit)
	if err != nil {
		return fmt.Errorf("read %s response: %w", what, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		refused := fmt.Errorf("%s: %w", what, &awid.APIError{StatusCode: resp.StatusCode, Body: string(data)})
		if code := awid.RefusalCode(refused); code != "" {
			return withErrorCode(code, refused)
		}
		return refused
	}
	return json.Unmarshal(data, out)
}

// executeTeamSetServer publishes the server record of domain's team name
// naming url, signed by the pinned team key, and reads it back as connect
// verifies it.
func executeTeamSetServer(ctx context.Context, home standinghome.Home, nameFlag, namespace, url string, resolver awid.TXTResolver) (teamServerOutput, error) {
	return setTeamServer(ctx, nameFlag, namespace, url, resolver, homeTeamAuthority(home, resolver))
}

// setTeamServer is executeTeamSetServer with the team's authority from
// source, whose team read verifies the published record.
func setTeamServer(ctx context.Context, nameFlag, namespace, url string, resolver awid.TXTResolver, source teamAuthoritySource) (teamServerOutput, error) {
	name, err := teamName(nameFlag)
	if err != nil {
		return teamServerOutput{}, err
	}
	domain, err := normalizeNamespaceDomain(namespace)
	if err != nil {
		return teamServerOutput{}, err
	}
	serverURL, _, err := awid.CanonicalTeamServerURL(strings.TrimSpace(url))
	if err != nil {
		return teamServerOutput{}, usage("--url: %v", err)
	}
	authority, err := source(ctx, domain, name)
	if err != nil {
		return teamServerOutput{}, err
	}
	defer authority.close()
	team, key := authority.team, authority.key
	keyDID := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	record := awid.NewTeamServerRecord(team.teamID, keyDID, serverURL, time.Now().UTC())
	signature, err := awid.SignTeamServerRecord(key, record)
	if err != nil {
		return teamServerOutput{}, err
	}
	if _, err := team.registry.PublishTeamServerRecord(ctx, team.pin, team.domain, team.name, record, signature); err != nil {
		var refused *awid.RegistryError
		if errors.As(err, &refused) && refused.StatusCode == http.StatusConflict && strings.Contains(refused.Detail, "not_newer") {
			return teamServerOutput{}, fmt.Errorf("publish team server for %s: the registry already holds a record at least as new; retry after its issued_at (not_newer): %w", team.teamID, err)
		}
		return teamServerOutput{}, fmt.Errorf("publish team server for %s: %w", team.teamID, err)
	}
	noteTeamServerSet()
	verified, err := readTeamServerWith(ctx, resolver, team.pin, team.domain, team.name, team.teamID, authority.read)
	if err != nil {
		return teamServerOutput{}, fmt.Errorf("read back the published team server for %s: %w", team.teamID, err)
	}
	if verified.ServerURL != serverURL {
		return teamServerOutput{}, fmt.Errorf("the registry's team server record for %s names %s, not %s", team.teamID, verified.ServerURL, serverURL)
	}
	return teamServerResult("published", team.teamID, team.pin, verified), nil
}

// executeTeamShowServer reports the server record of domain's team name as
// connect verifies it, in any home: a fresh one reads anonymously. The registry is the one this home records for the
// team, checked against the namespace's _awid record as connect checks it;
// a home that records none reads it from that record alone, which must name
// it.
func executeTeamShowServer(ctx context.Context, home standinghome.Home, nameFlag, namespace string, resolver awid.TXTResolver) (teamServerOutput, error) {
	name, err := teamName(nameFlag)
	if err != nil {
		return teamServerOutput{}, err
	}
	domain, err := normalizeNamespaceDomain(namespace)
	if err != nil {
		return teamServerOutput{}, err
	}
	teamID := awid.BuildTeamID(domain, name)
	pin, err := recordedTeamPin(home, teamID, domain)
	if err != nil {
		return teamServerOutput{}, err
	}
	if pin != "" {
		if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
			return teamServerOutput{}, err
		}
	} else if pin, err = registrysel.DomainRegistry(ctx, resolver, domain, ""); err != nil {
		return teamServerOutput{}, fmt.Errorf("this home records no registry for %s, and %s names no usable one: %w", teamID, awid.AWIDTXTName(domain), err)
	}
	verified, err := readTeamServer(ctx, home, resolver, pin, domain, name, teamID)
	var missing *teamServerRecordMissing
	if errors.As(err, &missing) {
		return teamServerOutput{}, withErrorClassification("team_server_record_missing", err)
	}
	if err != nil {
		return teamServerOutput{}, err
	}
	return teamServerResult("verified", teamID, pin, verified), nil
}

// executePersonTeamShowServer is show-server for the person p, a member of
// the team: the team's registry is the one p's installed membership pins,
// which the team namespace's _awid record must allow, and the team is read
// at it as its member, through p's custody, so a private team's key is read
// too. The record is the registry's, verified under the team's current key;
// no service is asked. A person whose key their service holds signs nothing:
// the record and the key act that proves the team's key are public
// (heldTeamShowServer).
func executePersonTeamShowServer(ctx context.Context, p *personSelection, nameFlag, namespace string, resolver awid.TXTResolver) (teamServerOutput, error) {
	name, err := teamName(nameFlag)
	if err != nil {
		return teamServerOutput{}, err
	}
	domain, err := normalizeNamespaceDomain(namespace)
	if err != nil {
		return teamServerOutput{}, err
	}
	teamID := awid.BuildTeamID(domain, name)
	id, personDomain := strings.TrimSpace(p.ID), awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return teamServerOutput{}, usage(personSelectorsRequired)
	}
	if held, selection, err := heldSignIn(ctx, id, personDomain, resolver); err != nil {
		return teamServerOutput{}, err
	} else if held != nil {
		held.Close()
		return heldTeamShowServer(ctx, selection, name, domain, resolver)
	}
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return teamServerOutput{}, err
	}
	defer custody.close()
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return teamServerOutput{}, err
	}
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return teamServerOutput{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return teamServerOutput{}, err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return teamServerOutput{}, err
	}
	session.operation = "read the server record of " + membership.teamID + " as " + membership.cert.Alias
	session.watchSignals()
	defer session.close()
	read := personTeamRead(membership, selected.record.DIDKey, personSigner(session, personDomain, selected))
	verified, err := readTeamServerWith(ctx, resolver, membership.pin, membership.domain, membership.team, membership.teamID, read)
	var missing *teamServerRecordMissing
	if errors.As(err, &missing) {
		return teamServerOutput{}, withErrorClassification("team_server_record_missing", err)
	}
	if err != nil {
		return teamServerOutput{}, err
	}
	return teamServerResult("verified", membership.teamID, membership.pin, verified), nil
}

// recordedTeamPin is the registry this home records for teamID: its
// membership's, else the pin of the namespace controller it holds, else "".
// A fresh home records none.
func recordedTeamPin(home standinghome.Home, teamID, domain string) (string, error) {
	if home.State != standinghome.StateStanding {
		return "", nil
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("load team state: %w", err)
	}
	if membership := state.Membership(teamID); membership != nil && strings.TrimSpace(membership.RegistryURL) != "" {
		return awid.CanonicalRegistryServerOrigin(membership.RegistryURL)
	}
	if _, err := standinghome.LoadControllerMeta(home.Root, domain); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return idCreatePin(home, domain, "")
}

func teamServerResult(status, teamID, registryURL string, verified *awid.VerifiedTeamServerRecord) teamServerOutput {
	return teamServerOutput{
		Status:      status,
		TeamID:      teamID,
		ServerURL:   verified.ServerURL,
		Audience:    verified.Audience,
		IssuedAt:    verified.IssuedAt.UTC().Format(time.RFC3339),
		TeamDIDKey:  verified.TeamDIDKey,
		RegistryURL: registryURL,
	}
}

func formatTeamRegister(v any) string {
	out := v.(teamRegisterOutput)
	return fmt.Sprintf("Registered %s with %s (%s)\n  team key:   %s\n", out.AWIDTeamID, out.ServiceURL, out.Status, out.ControllerDID)
}

func formatTeamServer(v any) string {
	out := v.(teamServerOutput)
	var b strings.Builder
	if out.Status == "published" {
		fmt.Fprintf(&b, "Published team server for %s\n", out.TeamID)
	} else {
		fmt.Fprintf(&b, "Team server for %s (verified)\n", out.TeamID)
	}
	fmt.Fprintf(&b, "  server:     %s\n", out.ServerURL)
	fmt.Fprintf(&b, "  audience:   %s\n", out.Audience)
	fmt.Fprintf(&b, "  issued at:  %s\n", out.IssuedAt)
	fmt.Fprintf(&b, "  team key:   %s\n", out.TeamDIDKey)
	fmt.Fprintf(&b, "  registry:   %s\n", out.RegistryURL)
	return b.String()
}
