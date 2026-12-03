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

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The team's binding to its service, made by the team's operator: the home
// that created the team with `aweb id team create` and so holds its team key
// and the namespace controller's pin. register is aw's id team register
// (cli/go/cmd/aw/id_team.go executeTeamRegisterWithTarget at 8a93651be7), and
// set-server and show-server are aw's (cli/go/cmd/aw/id_team_server.go), on
// the home: the team key is the one the home holds, the registry is the
// controller's pin checked against the namespace's _awid record, and the
// published record is read back and verified as workspace connect verifies
// it (readTeamServer).

type teamServiceRequest struct {
	Name      string
	Namespace string
	Registry  string
	// Service is the service's origin for register, and its API base, mount
	// included, for set-server.
	Service  string
	Resolver awid.TXTResolver
}

type teamRegisterOutput struct {
	Status     string `json:"status"`
	TeamID     string `json:"team_id"`
	ServiceURL string `json:"service_url"`
	TeamDIDKey string `json:"team_did_key"`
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
	var request teamServiceRequest
	cmd := &cobra.Command{
		Use:   "register",
		Short: "Register the team with its service, signed by the team key this home holds",
		Long: "Register the team with the aweb service at --service, the service's public\n" +
			"origin (no path). The request is signed with the team key this home holds,\n" +
			"which must be the key the team's registry pins.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			request.Resolver = &awid.NetTXTResolver{}
			out, err := executeTeamRegister(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamRegister)
		},
	}
	teamServiceFlags(cmd, &request)
	cmd.Flags().StringVar(&request.Service, "service", "", "The service's public origin, as it signs registrations (no path)")
	return cmd
}

func newTeamSetServerCmd() *cobra.Command {
	var request teamServiceRequest
	cmd := &cobra.Command{
		Use:   "set-server",
		Short: "Publish the team's service at its registry, signed by the team key this home holds",
		Long: "Publish the team's aweb.team-server/1 record naming --service, the service's\n" +
			"API base with its mount (for example https://example.com/api), signed by the\n" +
			"team key this home holds. Members connect only to the base it names. The\n" +
			"record must be newer than the published one.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			request.Resolver = &awid.NetTXTResolver{}
			out, err := executeTeamSetServer(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamServer)
		},
	}
	teamServiceFlags(cmd, &request)
	cmd.Flags().StringVar(&request.Service, "service", "", "The service's API base, mount included")
	return cmd
}

func newTeamShowServerCmd() *cobra.Command {
	var request teamServiceRequest
	cmd := &cobra.Command{
		Use:   "show-server",
		Short: "Show the team's published service, verified against the team's current key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			request.Resolver = &awid.NetTXTResolver{}
			out, err := executeTeamShowServer(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamServer)
		},
	}
	teamServiceFlags(cmd, &request)
	return cmd
}

func teamServiceFlags(cmd *cobra.Command, request *teamServiceRequest) {
	cmd.Flags().StringVar(&request.Name, "name", "", "Team name")
	cmd.Flags().StringVar(&request.Namespace, "namespace", "", "Namespace domain whose controller this home holds")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The controller's pinned registry origin, when you name it")
}

// operatedTeam is the team req names, at the controller's pin.
type operatedTeam struct {
	domain   string
	name     string
	teamID   string
	pin      string
	registry *awid.RegistryClient
}

// selectOperatedTeam is the team and its registry: the pin of the namespace
// controller this home holds, which the namespace's _awid record must allow,
// checked before any registry request.
func selectOperatedTeam(ctx context.Context, home standinghome.Home, req teamServiceRequest) (operatedTeam, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		return operatedTeam{}, usage("--name is required")
	}
	domain, err := normalizeNamespaceDomain(req.Namespace)
	if err != nil {
		return operatedTeam{}, err
	}
	pin, err := idCreatePin(home, domain, req.Registry)
	if err != nil {
		return operatedTeam{}, err
	}
	if _, err := registrysel.CheckPin(ctx, req.Resolver, domain, pin); err != nil {
		return operatedTeam{}, err
	}
	registry, err := registrysel.Client(req.Resolver, pin)
	if err != nil {
		return operatedTeam{}, err
	}
	return operatedTeam{domain: domain, name: name, teamID: awid.BuildTeamID(domain, name), pin: pin, registry: registry}, nil
}

// pinnedTeamKey is the team key this home holds, refused unless the
// registry pins exactly that key. A private team's refusal of a read the
// team key signs is a refusal of that key.
func pinnedTeamKey(ctx context.Context, home standinghome.Home, team operatedTeam) (ed25519.PrivateKey, error) {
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

// executeTeamRegister registers req's team with the service at req.Service,
// its origin, as aw signs the registration: the canonical
// team_service_register payload under the team key, posted to the origin's
// /api/v1/teams/service-register.
func executeTeamRegister(ctx context.Context, home standinghome.Home, req teamServiceRequest) (teamRegisterOutput, error) {
	origin, err := awid.CanonicalServerOrigin(req.Service)
	if err != nil {
		return teamRegisterOutput{}, usage("--service: %v", err)
	}
	team, err := selectOperatedTeam(ctx, home, req)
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
		Status     string `json:"status"`
		TeamDIDKey string `json:"team_did_key"`
	}
	if err := postServiceRegister(ctx, origin+"/api", body, &answer); err != nil {
		return teamRegisterOutput{}, err
	}
	return teamRegisterOutput{
		Status:     firstNonEmpty(strings.TrimSpace(answer.Status), "registered"),
		TeamID:     team.teamID,
		ServiceURL: origin,
		TeamDIDKey: firstNonEmpty(strings.TrimSpace(answer.TeamDIDKey), awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))),
	}, nil
}

// postServiceRegister is aw's postTeamRegister: a refusal carries the
// service's status, its code when it has one, and its detail.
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
		refused := &awid.APIError{StatusCode: resp.StatusCode, Body: string(data)}
		code := firstNonEmpty(awid.RefusalCode(refused), "service_register_refused")
		return refuse(code, "service register: http %d: %s", resp.StatusCode, awid.SanitizeErrorText(strings.TrimSpace(string(data))))
	}
	return json.Unmarshal(data, out)
}

// executeTeamSetServer publishes req's team server record naming
// req.Service, signed by the pinned team key, and reads it back as connect
// verifies it.
func executeTeamSetServer(ctx context.Context, home standinghome.Home, req teamServiceRequest) (teamServerOutput, error) {
	serverURL, _, err := awid.CanonicalTeamServerURL(strings.TrimSpace(req.Service))
	if err != nil {
		return teamServerOutput{}, usage("--service: %v", err)
	}
	team, err := selectOperatedTeam(ctx, home, req)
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
			return teamServerOutput{}, refuse("not_newer", "publish team server for %s: the registry already holds a record at least as new; retry after its issued_at", team.teamID)
		}
		return teamServerOutput{}, fmt.Errorf("publish team server for %s: %w", team.teamID, err)
	}
	verified, err := readTeamServer(ctx, home, req.Resolver, team.pin, team.domain, team.name, team.teamID)
	if err != nil {
		return teamServerOutput{}, fmt.Errorf("read back the published team server for %s: %w", team.teamID, err)
	}
	if verified.ServerURL != serverURL {
		return teamServerOutput{}, fmt.Errorf("the registry's team server record for %s names %s, not %s", team.teamID, verified.ServerURL, serverURL)
	}
	return teamServerResult("published", team, verified), nil
}

// executeTeamShowServer reports req's team server record as connect verifies
// it.
func executeTeamShowServer(ctx context.Context, home standinghome.Home, req teamServiceRequest) (teamServerOutput, error) {
	team, err := selectOperatedTeam(ctx, home, req)
	if err != nil {
		return teamServerOutput{}, err
	}
	verified, err := readTeamServer(ctx, home, req.Resolver, team.pin, team.domain, team.name, team.teamID)
	if err != nil {
		return teamServerOutput{}, err
	}
	return teamServerResult("verified", team, verified), nil
}

func teamServerResult(status string, team operatedTeam, verified *awid.VerifiedTeamServerRecord) teamServerOutput {
	return teamServerOutput{
		Status:      status,
		TeamID:      team.teamID,
		ServerURL:   verified.ServerURL,
		Audience:    verified.Audience,
		IssuedAt:    verified.IssuedAt.UTC().Format(time.RFC3339),
		TeamDIDKey:  verified.TeamDIDKey,
		RegistryURL: team.pin,
	}
}

func formatTeamRegister(v any) string {
	out := v.(teamRegisterOutput)
	return fmt.Sprintf("Registered %s with %s\n  team key:   %s\n", out.TeamID, out.ServiceURL, out.TeamDIDKey)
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
