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
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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
// workspace connect verifies it (readTeamServer).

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
	var service string
	cmd := &cobra.Command{
		Use:   "register",
		Short: "Register the team with its service, signed by the team key this home holds",
		Long: "Register the team --team names (canonical team id) with the aweb service at\n" +
			"--service, the service's API base with its mount (for example\n" +
			"https://example.com/api, or https://example.com for a service served at its\n" +
			"origin's root), as set-server and workspace connect name it. The request is\n" +
			"signed, naming the service's public origin, with the team key this home\n" +
			"holds, which must be the key the team's registry pins.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamRegister(cmd.Context(), home, selectedTeam(cmd), service, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamRegister)
		},
	}
	cmd.Flags().StringVar(&service, "service", "", "The service's API base, with its mount")
	return cmd
}

func newTeamSetServerCmd() *cobra.Command {
	var namespace, url string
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
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamSetServer(cmd.Context(), home, selectedTeam(cmd), namespace, url, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamServer)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "", "Namespace domain whose controller this home holds")
	cmd.Flags().StringVar(&url, "url", "", "The service's API base, mount included")
	return cmd
}

func newTeamShowServerCmd() *cobra.Command {
	var namespace string
	cmd := &cobra.Command{
		Use:   "show-server",
		Short: "Show the team's published service, verified against the team's current key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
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
	keyDID := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	current, err := team.registry.GetTeam(ctx, team.pin, team.domain, team.name, key)
	if awid.IsTeamPrivateError(err) {
		return nil, fmt.Errorf("this home's team key %s is not the team key the registry pins for %s: the registry refused the read it signed", keyDID, team.teamID)
	}
	if err != nil {
		return nil, fmt.Errorf("load AWID team %s: %w", team.teamID, err)
	}
	if pinned := strings.TrimSpace(current.TeamDIDKey); pinned != keyDID {
		return nil, fmt.Errorf("this home's team key %s is not the team key the registry pins for %s (%s)", keyDID, team.teamID, pinned)
	}
	return key, nil
}

// executeTeamRegister registers teamID with the service at service, its API
// base, as aw signs the registration: the canonical team_service_register
// payload naming the base's origin, under the pinned team key, posted to the
// base's /v1/teams/service-register. The answer reports the signed request;
// the service supplies only its outcome.
func executeTeamRegister(ctx context.Context, home standinghome.Home, teamID, service string, resolver awid.TXTResolver) (teamRegisterOutput, error) {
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
	team, err := selectControlledTeam(ctx, home, resolver, awconfig.NormalizeDomain(domain), name)
	if err != nil {
		return teamRegisterOutput{}, err
	}
	key, err := pinnedTeamKey(ctx, home, team)
	if err != nil {
		return teamRegisterOutput{}, err
	}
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
	if err := postServiceRegister(ctx, base, body, &answer); err != nil {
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

// postServiceRegister is aw's postTeamRegister: a refusal is the service's
// answer, its open code kept as the error's code.
func postServiceRegister(ctx context.Context, base string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/teams/service-register", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: awid.APITimeout(), Transport: awid.NewAPITransport()}
	resp, err := awid.DoServerRequest(client, req, base)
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
		return fmt.Errorf("read service register response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		refused := fmt.Errorf("service register: %w", &awid.APIError{StatusCode: resp.StatusCode, Body: string(data)})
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
	team, err := selectControlledTeam(ctx, home, resolver, domain, name)
	if err != nil {
		return teamServerOutput{}, err
	}
	key, err := pinnedTeamKey(ctx, home, team)
	if err != nil {
		return teamServerOutput{}, err
	}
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
	verified, err := readTeamServer(ctx, home, resolver, team.pin, team.domain, team.name, team.teamID)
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
