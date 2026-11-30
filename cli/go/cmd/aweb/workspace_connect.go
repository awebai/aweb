package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/registrysel"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/spf13/cobra"
)

// workspace connect is aw's (cli/go/cmd/aw/service.go:47 runServiceInit and
// init_connect.go:79-242 initCertificateConnectWithOptions at 8a93651be7) on
// the standing home: it sends the home's certificate-signed POST /v1/connect
// and records the binding in aw's own files, workspace.yaml's aweb_url and the
// team's teams.yaml membership, which standinghome.LoadService then reads for
// every signed request (docs/design/aweb-cli.md §1.2, §3.1).

type connectRequest struct {
	Hostname      string `json:"hostname"`
	WorkspacePath string `json:"workspace_path"`
}

type connectResponse struct {
	AgentType   string `json:"agent_type"`
	TeamID      string `json:"team_id"`
	Alias       string `json:"alias"`
	AgentID     string `json:"agent_id"`
	WorkspaceID string `json:"workspace_id"`
	RepoID      string `json:"repo_id"`
	TeamDIDKey  string `json:"team_did_key"`
}

type connectOutput struct {
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	AwebURL       string `json:"aweb_url"`
	WorkspaceID   string `json:"workspace_id,omitempty"`
	StableID      string `json:"stable_id,omitempty"`
	Address       string `json:"address,omitempty"`
	IdentityScope string `json:"identity_scope,omitempty"`
}

func newWorkspaceCommand() *cobra.Command {
	workspace := &cobra.Command{Use: "workspace", Short: "The selected home's service workspace"}
	workspace.AddCommand(newWorkspaceConnectCmd(), newWorkspaceStatusCmd())
	return workspace
}

func newWorkspaceConnectCmd() *cobra.Command {
	var service, team string
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Connect this home to its team's service using its team certificate",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeWorkspaceConnect(cmd.Context(), home, service, team, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatConnect)
		},
	}
	cmd.Flags().StringVar(&service, "service", "", "The service's exact API base")
	cmd.Flags().StringVar(&team, "team", "", "Canonical AWID team id; defaults to the home's active team")
	return cmd
}

// executeWorkspaceConnect connects the home's membership in teamID to the
// service at serviceURL. Before any request to the service it checks, in this
// order: the service is an exact canonical base, mount included; the home
// holds the team's certificate and its signing key matches it; the home is
// not already bound to another service; the team's registry (chosen as id
// team members chooses it) is allowed by the domain's _awid record and is not
// the frozen registry; and the team's server record at that registry verifies
// under the team's current key and names exactly serviceURL (aw's show-server
// read, cli/go/cmd/aw/id_team_server.go:234-260; docs/awid-sot.md:993-1011,
// 1025-1039). A refused candidate service receives no request. The service's
// own discovery is not consulted: it is the candidate's own assertion and
// cannot show that the team chose it (docs/design/aweb-cli.md §2.1).
func executeWorkspaceConnect(ctx context.Context, home standinghome.Home, serviceURL, teamID string, resolver awid.TXTResolver) (connectOutput, error) {
	serviceURL = strings.TrimSpace(serviceURL)
	if serviceURL == "" {
		return connectOutput{}, fmt.Errorf("--service is required")
	}
	base, _, err := awid.CanonicalTeamServerURL(serviceURL)
	if err != nil {
		return connectOutput{}, fmt.Errorf("--service: %w", err)
	}
	if base != serviceURL {
		return connectOutput{}, fmt.Errorf("--service must be the service's exact canonical base %s", base)
	}

	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return connectOutput{}, fmt.Errorf("this home has no teams.yaml; install the team's certificate first")
		}
		return connectOutput{}, err
	}
	if teamID = strings.TrimSpace(teamID); teamID == "" {
		teamID = strings.TrimSpace(state.ActiveTeam)
	}
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil {
		return connectOutput{}, err
	}
	teamID = awid.BuildTeamID(domain, team)
	if state.Membership(teamID) == nil {
		return connectOutput{}, fmt.Errorf("team certificate for %s is not installed in this home; install it first", teamID)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, teamID)
	if err != nil {
		return connectOutput{}, fmt.Errorf("load team certificate: %w", err)
	}
	signingKey, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return connectOutput{}, fmt.Errorf("load signing key: %w", err)
	}
	if didKey := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey)); didKey != cert.MemberDIDKey {
		return connectOutput{}, fmt.Errorf("signing key did:key %s does not match certificate member_did_key %s", didKey, cert.MemberDIDKey)
	}

	workspacePath := filepath.Join(home.Root, "workspace.yaml")
	if err := checkBinding(workspacePath, base); err != nil {
		return connectOutput{}, err
	}
	pin, err := teamRegistry(home, state, teamID, domain, "")
	if err != nil {
		return connectOutput{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return connectOutput{}, err
	}
	if err := verifyTeamServer(ctx, home, resolver, pin, domain, team, teamID, base); err != nil {
		return connectOutput{}, err
	}

	hostname, _ := os.Hostname()
	resp, err := postConnect(ctx, base, signingKey, cert, connectRequest{Hostname: hostname, WorkspacePath: home.Root})
	if err != nil {
		return connectOutput{}, err
	}
	if resp.TeamID != teamID {
		return connectOutput{}, fmt.Errorf("the service connected team %q, not %s", resp.TeamID, teamID)
	}

	certPath := state.Membership(teamID).CertPath
	if err := recordConnect(home, teamID, certPath, base, hostname, cert, resp); err != nil {
		return connectOutput{}, err
	}
	return connectOutput{
		Status:        "connected",
		TeamID:        resp.TeamID,
		Alias:         resp.Alias,
		AwebURL:       base,
		WorkspaceID:   resp.WorkspaceID,
		StableID:      strings.TrimSpace(cert.MemberDIDAW),
		Address:       strings.TrimSpace(cert.MemberAddress),
		IdentityScope: awid.NormalizeIdentityScope(cert.IdentityScope),
	}, nil
}

// recordConnect writes the binding aw writes on connect (init_connect.go:
// 143-210): the team's membership gains the service and becomes active, and
// workspace.yaml records the service with this team's workspace. It holds the
// home's write lock, the exclusive lock on standing-home.json
// (docs/design/aweb-cli.md §3.1), and under it reads the membership and the
// binding again, so a change made while the request was out is refused, never
// overwritten. aw's credential generation files, which keep a custody
// service's view coherent, are not written: the standing home table has no
// rows for them.
func recordConnect(home standinghome.Home, teamID, certPath, base, hostname string, cert *awid.TeamCertificate, resp *connectResponse) error {
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		return fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return err
	}
	membership := state.Membership(teamID)
	if membership == nil || membership.CertPath != certPath {
		return fmt.Errorf("the membership in %s changed while connecting; connect again", teamID)
	}
	workspacePath := filepath.Join(home.Root, "workspace.yaml")
	if err := checkBinding(workspacePath, base); err != nil {
		return err
	}
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(workspacePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if workspace == nil {
		workspace = &awconfig.WorktreeWorkspace{}
	}
	membership.Alias = resp.Alias
	membership.AwebURL = base
	state.ActiveTeam = teamID
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
		return err
	}
	workspace.AwebURL = base
	upsertWorkspaceMembership(workspace, awconfig.WorktreeMembership{
		TeamID:      resp.TeamID,
		Alias:       resp.Alias,
		WorkspaceID: resp.WorkspaceID,
		CertPath:    filepath.ToSlash(certPath),
		JoinedAt:    strings.TrimSpace(cert.IssuedAt),
	})
	workspace.RepoID = resp.RepoID
	workspace.CanonicalOrigin = ""
	workspace.AgentType = resp.AgentType
	workspace.Hostname = hostname
	workspace.WorkspacePath = home.Root
	workspace.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return awconfig.SaveWorktreeWorkspaceTo(workspacePath, workspace)
}

// checkBinding refuses a home already bound to another service: a standing
// home is bound to one service (docs/design/aweb-cli.md §3.1, workspace.yaml).
func checkBinding(workspacePath, base string) error {
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(workspacePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if stored := strings.TrimSpace(workspace.AwebURL); stored != "" && stored != base {
		return fmt.Errorf("this home is bound to another service; a standing home is bound to one service")
	}
	return nil
}

// verifyTeamServer reads the team's server record from the pinned registry
// and verifies it under the team's current key, as aw's show-server does; the
// verified server_url must be base exactly, mount included.
func verifyTeamServer(ctx context.Context, home standinghome.Home, resolver awid.TXTResolver, pin, domain, team, teamID, base string) error {
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
		return err
	}
	stored, err := client.GetTeamServerRecord(ctx, pin, domain, team)
	if err != nil {
		var missing *awid.RegistryError
		if errors.As(err, &missing) && missing.StatusCode == http.StatusNotFound {
			return fmt.Errorf("no team server record is published for %s, so no service is verified for it", teamID)
		}
		return fmt.Errorf("read team server for %s: %w", teamID, err)
	}
	signers, err := teamReadSigners(home.Root, domain, team)
	if err != nil {
		return err
	}
	var current *awid.RegistryTeam
	if err := readSignedTeamState(signers, func(key ed25519.PrivateKey) error {
		var readErr error
		current, readErr = client.GetTeam(ctx, pin, domain, team, key)
		return readErr
	}); err != nil {
		if friendly := friendlyTeamReadError(err, teamID, len(signers) > 0); friendly != err {
			return friendly
		}
		return fmt.Errorf("load AWID team %s: %w", teamID, err)
	}
	verified, err := awid.VerifyTeamServerRecord(stored.Record, stored.Signature, teamID, strings.TrimSpace(current.TeamDIDKey), time.Now())
	if err != nil {
		return fmt.Errorf("team server record for %s does not verify: %w", teamID, err)
	}
	if verified.ServerURL != base {
		return fmt.Errorf("--service is not the server that %s's verified team server record names", teamID)
	}
	return nil
}

// postConnect is aw's (init_connect.go:288-322): the request is signed with
// the home's key under its team certificate by awid's certificate client.
func postConnect(ctx context.Context, base string, signingKey ed25519.PrivateKey, cert *awid.TeamCertificate, body connectRequest) (*connectResponse, error) {
	client, err := awid.NewWithCertificate(base, signingKey, cert)
	if err != nil {
		return nil, err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	resp, err := client.DoRaw(ctx, http.MethodPost, "/v1/connect", "application/json", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := awid.ReadAllBounded(resp.Body, awid.MaxResponseSize)
	if err != nil {
		return nil, fmt.Errorf("read connect response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("POST /v1/connect returned %d: %s", resp.StatusCode, awid.SanitizeErrorText(string(data)))
	}
	var result connectResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode connect response: %w", err)
	}
	return &result, nil
}

// upsertWorkspaceMembership is aw's upsertWorkspaceMembershipCache
// (cli/go/cmd/aw/id_team.go:3655): one binding per team.
func upsertWorkspaceMembership(workspace *awconfig.WorktreeWorkspace, membership awconfig.WorktreeMembership) {
	for i := range workspace.Memberships {
		if workspace.Memberships[i].TeamID == membership.TeamID {
			workspace.Memberships[i] = membership
			return
		}
	}
	workspace.Memberships = append(workspace.Memberships, membership)
}

func formatConnect(v any) string {
	out := v.(connectOutput)
	return fmt.Sprintf("Connected %s to %s as %s (workspace %s)\n", out.TeamID, out.AwebURL, out.Alias, firstNonEmpty(out.WorkspaceID, "-"))
}
