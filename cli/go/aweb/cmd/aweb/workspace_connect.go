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
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	streampolicy "github.com/awebai/aw/aweb/run"
	"github.com/spf13/cobra"
)

// team connect is aw's workspace connect (cli/go/cmd/aw/service.go:47 runServiceInit and
// init_connect.go:79-242 initCertificateConnectWithOptions at 8a93651be7) on
// the standing home: it sends the home's certificate-signed POST /v1/connect
// and records the binding in aw's own files, workspace.yaml's aweb_url and the
// team's teams.yaml membership, which standinghome.LoadService then reads for
// every signed request (docs/design/aweb-cli.md §1.2, §3.1).

type connectRequest struct {
	Hostname      string `json:"hostname"`
	WorkspacePath string `json:"workspace_path"`
	// AgentType is the member's label in its team. Only a program's seat sends
	// one (agentTypeProgram): without it the service writes "agent".
	AgentType string `json:"agent_type,omitempty"`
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
	// AgentType is the label that the service gave a program's seat.
	AgentType string `json:"agent_type,omitempty"`
}

func newWorkspaceCommand() *cobra.Command {
	workspace := &cobra.Command{Use: "workspace", Short: "Show and retire this home's membership"}
	workspace.AddCommand(newWorkspaceStatusCmd(), newWorkspaceDeleteCmd())
	return workspace
}

func newTeamConnectCmd() *cobra.Command {
	var service, team, human, humanDomain, connectBinding string
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Connect this home to its team's service using its team certificate",
		Long: "Connect this home to its team's service using its team certificate.\n\n" +
			"Where no home is selected, the person signed in on this machine connects their\n" +
			"own membership instead; --human and --human-domain name another. The service\n" +
			"must verify them as a human. No home is written." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedConnect(cmd, connectBinding, team, service)
			}
			if held, err := heldMailOf(cmd); err != nil {
				return err
			} else if held != nil {
				if err := notForHeld(cmd, "the service connects you itself, and this says whether it has.", "service"); err != nil {
					return err
				}
				out, err := held.connected(commandContext(cmd))
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatHeldConnected)
			}
			person, err := actingPerson(cmd)
			if err != nil {
				return err
			}
			if person != nil {
				// The team service commands' resolver, as the join's own
				// connect uses (connectJoined), so the command a join
				// prints to retry it reads the same records.
				out, err := executePersonConnect(cmd.Context(), person, service, team, teamServiceResolver)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatConnect)
			}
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
	cmd.Flags().StringVar(&service, "service", "", "The service's exact API base; the one the team's verified server record names when not given")
	cmd.Flags().StringVar(&team, "team", "", "Canonical AWID team id; defaults to the home's active team")
	cmd.Flags().StringVar(&connectBinding, "expected-binding-file", "", "A seat binding's connect effect: connect the activated seat to its bound team's service")
	// The framework's flag, not a person's: it works, unlisted.
	_ = cmd.Flags().MarkHidden("expected-binding-file")
	addPersonFlags(cmd, &human, &humanDomain, "Connect")
	return cmd
}

// executeWorkspaceConnect connects the home's membership in teamID to the
// service at serviceURL. Before any request to the service it captures and
// checks one selection: serviceURL is an exact canonical base, mount
// included; the membership's own stored certificate names this team and its
// member key is the home's signing key; neither workspace.yaml nor the
// membership records another service; the team's registry passes the binding
// reader's own rule (standinghome.TeamRegistry) and the domain's _awid record;
// and the team's server record at that registry verifies under the team's
// current key and names exactly serviceURL (aw's show-server read,
// cli/go/cmd/aw/id_team_server.go:234-260; docs/awid-sot.md:993-1011,
// 1025-1039). A refused candidate receives no request. The service's own
// discovery is not consulted: it is the candidate's own assertion and cannot
// show that the team chose it (docs/design/aweb-cli.md §2.1). For a home that
// is its own nearest registered identity in a team another registry serves
// (standinghome.Registries), connect carries the identity's ID statement
// alone, read at the identity's own pin (idStatementSource). Given no
// serviceURL, it connects to the base the team's verified server record
// names (verifiedHomeService). A guarded connect's base is always its
// binding's.
func executeWorkspaceConnect(ctx context.Context, home standinghome.Home, serviceURL, teamID string, resolver awid.TXTResolver) (connectOutput, error) {
	if strings.TrimSpace(serviceURL) == "" {
		verified, err := verifiedHomeService(ctx, home, teamID, resolver)
		if err != nil {
			return connectOutput{}, err
		}
		serviceURL = verified
	}
	return executeWorkspaceConnectWith(ctx, home, serviceURL, teamID, resolver, nil)
}

// executeWorkspaceConnectWith is executeWorkspaceConnect with expect, when
// given, checked against the selection connect captures under its lock
// before any request and against the one it reselects under its lock before
// recording; with expect, a selection that changed or crossed is a
// seat_binding_mismatch, the guarded connect's refusal.
func executeWorkspaceConnectWith(ctx context.Context, home standinghome.Home, serviceURL, teamID string, resolver awid.TXTResolver, expect func(connectSelection) error) (connectOutput, error) {
	base, err := checkServiceBase(serviceURL)
	if err != nil {
		return connectOutput{}, err
	}
	selection, signingKey, err := lockedSelection(home, teamID, base, expect)
	if err != nil {
		return connectOutput{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, selection.domain, selection.registry); err != nil {
		return connectOutput{}, err
	}
	if _, err := verifyTeamServer(ctx, home, resolver, selection.registry, selection.domain, selection.team, selection.teamID, base); err != nil {
		return connectOutput{}, err
	}

	hostname, _ := os.Hostname()
	request := connectRequest{Hostname: hostname, WorkspacePath: home.Root}
	program, err := standinghome.ReadProgram(home.Root)
	if err != nil {
		return connectOutput{}, err
	}
	if program != nil {
		request.AgentType = agentTypeProgram
	}
	cert := selection.cert
	identity := newIDStatementSource(selection.identity, selection.chain, signingKey, selection.identityRegistry, nil, resolver)
	resp, err := postConnect(ctx, base, signingKey, cert, selection.chain, request, identity, selection.registry)
	if err != nil {
		return connectOutput{}, err
	}
	if afterConnectSent != nil {
		afterConnectSent()
	}
	switch {
	case resp.TeamID != selection.teamID:
		return connectOutput{}, fmt.Errorf("the service connected team %q, not %s", resp.TeamID, selection.teamID)
	case resp.Alias != cert.Alias:
		return connectOutput{}, fmt.Errorf("the service connected %s as %q, not the certificate's name %q", selection.teamID, resp.Alias, cert.Alias)
	case strings.TrimSpace(resp.WorkspaceID) == "":
		return connectOutput{}, fmt.Errorf("the service's connect answer has no workspace for %s", selection.teamID)
	}
	if err := recordConnect(home, selection, base, hostname, resp, expect); err != nil {
		return connectOutput{}, err
	}
	out := connectOutput{
		Status:        "connected",
		TeamID:        resp.TeamID,
		Alias:         resp.Alias,
		AwebURL:       base,
		WorkspaceID:   resp.WorkspaceID,
		StableID:      strings.TrimSpace(cert.MemberDIDAW),
		Address:       strings.TrimSpace(cert.MemberAddress),
		IdentityScope: awid.NormalizeIdentityScope(cert.IdentityScope),
	}
	if program != nil {
		// Whoever makes the seat checks it (framework/lib/programs.mjs).
		out.AgentType = resp.AgentType
	}
	return out, nil
}

// checkServiceBase is --service as an exact canonical base, mount included.
func checkServiceBase(serviceURL string) (string, error) {
	serviceURL = strings.TrimSpace(serviceURL)
	if serviceURL == "" {
		return "", fmt.Errorf("--service is required")
	}
	base, _, err := awid.CanonicalTeamServerURL(serviceURL)
	if err != nil {
		return "", fmt.Errorf("--service: %w", err)
	}
	if base != serviceURL {
		return "", fmt.Errorf("--service must be the service's exact canonical base %s", base)
	}
	return base, nil
}

// connectSelection is what a connect checked before its request and checks
// again before it records the binding.
type connectSelection struct {
	teamID, domain, team string
	certPath             string
	certBytes            []byte
	cert                 *awid.TeamCertificate
	didKey               string
	registry             string
	// identityRegistry, identity and chain select the holder's ID statement
	// for a team another registry serves (standinghome.Registries).
	identityRegistry string
	identity         *awconfig.WorktreeIdentity
	chain            map[string]any
}

func (s connectSelection) same(other connectSelection) bool {
	return s.teamID == other.teamID && s.certPath == other.certPath && bytes.Equal(s.certBytes, other.certBytes) &&
		s.didKey == other.didKey && s.registry == other.registry && s.identityRegistry == other.identityRegistry
}

// selectConnect reads the home's selection for teamID (the active team when
// empty), refusing before any request what the binding reader would refuse.
func selectConnect(home standinghome.Home, teamID, base string) (connectSelection, ed25519.PrivateKey, error) {
	teamID, domain, team, membership, err := homeMembership(home, teamID)
	if err != nil {
		return connectSelection{}, nil, err
	}
	if recorded := strings.TrimSpace(membership.AwebURL); recorded != "" && recorded != base {
		return connectSelection{}, nil, fmt.Errorf("team %s already records another service; a standing home is bound to one service", teamID)
	}
	// The membership's own stored certificate, as aw's stored-path loader
	// reads it (cli/go/cmd/aw/helpers.go:712-733).
	certFile, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: home.Root}, membership.CertPath)
	if err != nil {
		return connectSelection{}, nil, err
	}
	certBytes, err := os.ReadFile(certFile)
	if err != nil {
		return connectSelection{}, nil, fmt.Errorf("load team certificate for %s: %w", teamID, err)
	}
	// The one reading of the certificate is both what the request is signed
	// with and what is compared before the binding is recorded; it is decoded
	// as awid.LoadTeamCertificate decodes the file.
	var cert awid.TeamCertificate
	if err := json.Unmarshal(certBytes, &cert); err != nil {
		return connectSelection{}, nil, fmt.Errorf("parse certificate %s: %w", membership.CertPath, err)
	}
	if strings.TrimSpace(cert.Team) != teamID {
		return connectSelection{}, nil, fmt.Errorf("the certificate the membership in %s names is for team %q", teamID, cert.Team)
	}
	signingKey, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return connectSelection{}, nil, fmt.Errorf("load signing key: %w", err)
	}
	didKey := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	if didKey != cert.MemberDIDKey {
		return connectSelection{}, nil, fmt.Errorf("signing key did:key %s does not match certificate member_did_key %s", didKey, cert.MemberDIDKey)
	}
	if err := checkBinding(filepath.Join(home.Root, "workspace.yaml"), base); err != nil {
		return connectSelection{}, nil, err
	}
	registry, identityRegistry, err := standinghome.Registries(home, teamID)
	if err != nil {
		return connectSelection{}, nil, err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return connectSelection{}, nil, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	chain, err := standinghome.LoadInstalledChain(home.Root)
	if err != nil {
		return connectSelection{}, nil, err
	}
	return connectSelection{
		teamID: teamID, domain: domain, team: team,
		certPath: membership.CertPath, certBytes: certBytes, cert: &cert,
		didKey: didKey, registry: registry,
		identityRegistry: identityRegistry, identity: identity, chain: chain,
	}, signingKey, nil
}

// homeMembership is the home's installed membership in teamID (the active
// team when empty), with the team id in canonical form and its parts.
func homeMembership(home standinghome.Home, teamID string) (string, string, string, *awconfig.TeamMembership, error) {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", "", nil, fmt.Errorf("this home has no teams.yaml; install the team's certificate first")
		}
		return "", "", "", nil, err
	}
	if teamID = strings.TrimSpace(teamID); teamID == "" {
		teamID = strings.TrimSpace(state.ActiveTeam)
	}
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil {
		return "", "", "", nil, err
	}
	teamID = awid.BuildTeamID(domain, team)
	membership := state.Membership(teamID)
	if membership == nil {
		return "", "", "", nil, fmt.Errorf("team certificate for %s is not installed in this home; install it first", teamID)
	}
	return teamID, domain, team, membership, nil
}

// verifiedHomeService is the service a connect given no --service uses: the
// server_url of the team's server record, read at the membership's pinned
// registry and verified under the team's current key, as personTeamService
// reads it for a person. Connect then checks the home and the record against
// that base exactly as it checks a given --service, so a record that names no
// service, or a home bound to another, is refused before any request.
func verifiedHomeService(ctx context.Context, home standinghome.Home, teamID string, resolver awid.TXTResolver) (string, error) {
	teamID, domain, team, _, err := homeMembership(home, teamID)
	if err != nil {
		return "", err
	}
	registry, _, err := standinghome.Registries(home, teamID)
	if err != nil {
		return "", err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, registry); err != nil {
		return "", err
	}
	verified, err := readTeamServerWith(ctx, resolver, registry, domain, team, teamID, homeTeamRead(home, domain, team, teamID))
	if err != nil {
		return "", err
	}
	return verified.ServerURL, nil
}

// lockedSelection reads the selection under the home's write lock and
// releases the lock before any request.
func lockedSelection(home standinghome.Home, teamID, base string, expect func(connectSelection) error) (connectSelection, ed25519.PrivateKey, error) {
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		return connectSelection{}, nil, fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	selection, key, err := selectConnect(home, teamID, base)
	if err != nil {
		return connectSelection{}, nil, expectedSelectionError(expect, err)
	}
	if expect != nil {
		if err := expect(selection); err != nil {
			return connectSelection{}, nil, err
		}
	}
	return selection, key, nil
}

// expectedSelectionError is a selection error as a guarded connect answers
// it: a crossed local registry is a seat_binding_mismatch; every other
// error, and every error of an ordinary connect, passes as it is.
func expectedSelectionError(expect func(connectSelection) error, err error) error {
	if expect != nil && standinghome.CrossedRegistry(err) {
		return seatBindingMismatch("the home's own records disagree on its team's registry: %v", err)
	}
	return err
}

// afterConnectSent runs between the connect request and recording its
// binding; a test sets it to change the home there.
var afterConnectSent func()

// saveConnectedWorkspace writes workspace.yaml; a variable, as in aw
// (cli/go/cmd/aw/workspace.go saveWorktreeWorkspaceTo), so a test can
// interrupt the update between its two writes.
var saveConnectedWorkspace = awconfig.SaveWorktreeWorkspaceTo

// recordConnect writes the binding aw writes on connect, as aw writes it: one
// recoverable credential update of teams.yaml and workspace.yaml
// (awconfig.UpdateCredentials; init_connect.go:143-210). It holds the home's
// write lock, the exclusive lock on standing-home.json
// (docs/design/aweb-cli.md §3.1), and makes no request under it. Under the
// lock the selection is read again and must be the one the request was
// signed for: the same stored certificate, bytes, signing identity and
// registry, and no other service recorded meanwhile. An update this connect
// began and was interrupted in is completed by running it again; until then
// standinghome.LoadService refuses the home.
func recordConnect(home standinghome.Home, selection connectSelection, base, hostname string, resp *connectResponse, expect func(connectSelection) error) error {
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		return fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	op := awconfig.CredentialOperation{Command: "connect", Intent: awconfig.CredentialIntent(map[string]any{
		"team_id": resp.TeamID, "aweb_url": base, "workspace_id": resp.WorkspaceID})}
	return awconfig.UpdateCredentials(home.Root, op, func(begin func() error) error {
		current, _, err := selectConnect(home, selection.teamID, base)
		if err != nil {
			return expectedSelectionError(expect, err)
		}
		if !current.same(selection) {
			if expect != nil {
				return seatBindingMismatch("the membership in %s changed while connecting; nothing was recorded", selection.teamID)
			}
			return fmt.Errorf("the membership in %s changed while connecting; connect again", selection.teamID)
		}
		if err := begin(); err != nil {
			return err
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			return err
		}
		membership := state.Membership(selection.teamID)
		membership.Alias = resp.Alias
		membership.AwebURL = base
		state.ActiveTeam = selection.teamID
		if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
			return err
		}
		workspacePath := filepath.Join(home.Root, "workspace.yaml")
		workspace, err := awconfig.LoadWorktreeWorkspaceFrom(workspacePath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if workspace == nil {
			workspace = &awconfig.WorktreeWorkspace{}
		}
		workspace.AwebURL = base
		upsertWorkspaceMembership(workspace, awconfig.WorktreeMembership{
			TeamID:      resp.TeamID,
			Alias:       resp.Alias,
			WorkspaceID: resp.WorkspaceID,
			CertPath:    filepath.ToSlash(selection.certPath),
			JoinedAt:    strings.TrimSpace(selection.cert.IssuedAt),
		})
		workspace.RepoID = resp.RepoID
		workspace.CanonicalOrigin = ""
		workspace.AgentType = resp.AgentType
		workspace.Hostname = hostname
		workspace.WorkspacePath = home.Root
		workspace.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		return saveConnectedWorkspace(workspacePath, workspace)
	})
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
// verified server_url must be base exactly, mount included. It returns the
// team key the record verified under.
func verifyTeamServer(ctx context.Context, home standinghome.Home, resolver awid.TXTResolver, pin, domain, team, teamID, base string) (string, error) {
	return verifyTeamServerRead(ctx, resolver, pin, domain, team, teamID, base, homeTeamRead(home, domain, team, teamID))
}

// verifyTeamServerRead is verifyTeamServer with the team's current key read
// by readTeam.
func verifyTeamServerRead(ctx context.Context, resolver awid.TXTResolver, pin, domain, team, teamID, base string, readTeam teamRead) (string, error) {
	verified, err := readTeamServerWith(ctx, resolver, pin, domain, team, teamID, readTeam)
	if err != nil {
		return "", err
	}
	if verified.ServerURL != base {
		return "", fmt.Errorf("--service is not the server that %s's verified team server record names", teamID)
	}
	return verified.TeamDIDKey, nil
}

// teamRead reads a team's current state at pin with client.
type teamRead func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error)

// readTeamServer reads teamID's server record at pin and verifies it against
// the team key the registry currently pins, read with the home's own keys.
func readTeamServer(ctx context.Context, home standinghome.Home, resolver awid.TXTResolver, pin, domain, team, teamID string) (*awid.VerifiedTeamServerRecord, error) {
	return readTeamServerWith(ctx, resolver, pin, domain, team, teamID, homeTeamRead(home, domain, team, teamID))
}

// homeTeamRead reads the team with the home's own keys; a fresh home holds no
// key, so its read of the team is anonymous.
func homeTeamRead(home standinghome.Home, domain, team, teamID string) teamRead {
	return homeTeamReadWithController(home, domain, team, teamID, true)
}

// Hosted invitation consumers may read with their selected identity, but never
// borrow a locally held team key as an alternative authority.
func homeTeamReadWithController(home standinghome.Home, domain, team, teamID string, controller bool) teamRead {
	return func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error) {
		var signers []ed25519.PrivateKey
		if home.State == standinghome.StateStanding {
			var err error
			if controller {
				if signers, err = teamReadSigners(home.Root, domain, team); err != nil {
					return nil, err
				}
			} else {
				key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, err
				}
				if key != nil {
					signers = append(signers, key)
				}
			}
		}
		var current *awid.RegistryTeam
		if err := readSignedTeamState(signers, func(key ed25519.PrivateKey) error {
			var readErr error
			current, readErr = client.GetTeam(ctx, pin, domain, team, key)
			return readErr
		}); err != nil {
			if friendly := friendlyTeamReadError(err, teamID, len(signers) > 0); friendly != err {
				return nil, friendly
			}
			return nil, fmt.Errorf("load AWID team %s: %w", teamID, err)
		}
		return current, nil
	}
}

// readTeamServerWith reads teamID's server record at pin and verifies it
// against the team key the registry currently pins, as readTeam reads it.
func readTeamServerWith(ctx context.Context, resolver awid.TXTResolver, pin, domain, team, teamID string, readTeam teamRead) (*awid.VerifiedTeamServerRecord, error) {
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
		return nil, err
	}
	stored, err := client.GetTeamServerRecord(ctx, pin, domain, team)
	if err != nil {
		var missing *awid.RegistryError
		if errors.As(err, &missing) && missing.StatusCode == http.StatusNotFound {
			return nil, &teamServerRecordMissing{teamID: teamID}
		}
		return nil, fmt.Errorf("read team server for %s: %w", teamID, err)
	}
	current, err := readTeam(ctx, client, pin)
	public := privateTeamMetadataRefusal(err)
	var teamKey string
	if public {
		teamKey, err = readPublicTeamRoutingKey(ctx, client, resolver, pin, domain, team, teamID)
	} else if err == nil {
		teamKey = strings.TrimSpace(current.TeamDIDKey)
	}
	if err != nil {
		return nil, err
	}
	verified, err := awid.VerifyTeamServerRecord(stored.Record, stored.Signature, teamID, teamKey, time.Now())
	if err != nil {
		if public {
			return nil, teamRoutingMismatch(teamID, err)
		}
		return nil, withErrorCode(codeTeamRoutingMismatch, fmt.Errorf("team server record for %s does not verify: %w; ask the team operator to republish its signed server record", teamID, err))
	}
	return verified, nil
}

// teamServerRecordMissing is the registry's not-found for a team's server
// record.
type teamServerRecordMissing struct{ teamID string }

func (e *teamServerRecordMissing) Error() string {
	return fmt.Sprintf("no team server record is published for %s, so no service is verified for it", e.teamID)
}

// postConnect is aw's (init_connect.go:288-322): the request is signed with
// the home's key under its team certificate by awid's certificate client.
// When identity supplies an ID statement for teamRegistry, the member's
// nearest registered identity selects another registry than its team, and
// connect carries that statement alone as the source of the handle it
// records (docs/team-auth-envelope-v2.md, "Ordinary member standing"). It
// carries no team statement: connect's own live check remains its authority.
func postConnect(ctx context.Context, base string, signingKey ed25519.PrivateKey, cert *awid.TeamCertificate, chain map[string]any, body connectRequest, identity awid.IDStatementSource, teamRegistry string) (*connectResponse, error) {
	client, err := awid.NewWithCertificate(base, signingKey, cert)
	if err != nil {
		return nil, err
	}
	// The chain belongs to the identity, never the team, and is carried as on
	// every ordinary request (configureStandingClient).
	if err := client.SetIDChain(chain); err != nil {
		return nil, err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	if identity != nil {
		if err := attachConnectIDStanding(ctx, client, identity, teamRegistry); err != nil {
			return nil, err
		}
	}
	return sendConnect(ctx, client, body)
}

// attachConnectIDStanding gives client's connect the holder's ID statement
// alone when identity's registry is not teamRegistry; with the same registry
// it attaches nothing and makes no request.
//
// A seat that carries its machine's statement waits for the wake service to
// keep one before it connects without (awaitMachineStatement).
func attachConnectIDStanding(ctx context.Context, client *awid.Client, identity awid.IDStatementSource, teamRegistry string) error {
	_, required, err := identity.Statement(ctx, teamRegistry)
	if err != nil {
		return err
	}
	if source, ok := identity.(*idStatementSource); ok && !required {
		if required, err = source.awaitMachineStatement(ctx, teamRegistry, os.Stderr); err != nil {
			return err
		}
	}
	if required {
		client.SetConnectIDStandingSource(connectIDStanding{identity: identity, teamRegistry: teamRegistry})
	}
	return nil
}

// connectMaxWaits bounds the times one connect waits for the service.
const connectMaxWaits = 6

// sendConnect sends the connect request with client and decodes the answer.
// A service that has not met the holder's registry starts following it at the
// first connect and answers standing_unavailable until it has read it: connect
// waits the time the service asks for and tries again.
func sendConnect(ctx context.Context, client *awid.Client, body connectRequest) (*connectResponse, error) {
	for waits := 0; ; waits++ {
		result, again, err := tryConnect(ctx, client, body)
		if err == nil || again == 0 || waits == connectMaxWaits {
			return result, err
		}
		if waits == 0 {
			fmt.Fprintln(os.Stderr, "The service cannot check your ID yet; waiting.")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(again):
		}
	}
}

// tryConnect is one connect request. A refusal for standing the service cannot
// check yet also answers how long the service asks to wait.
func tryConnect(ctx context.Context, client *awid.Client, body connectRequest) (*connectResponse, time.Duration, error) {
	resp, err := client.DoRaw(ctx, http.MethodPost, "/v1/connect", "application/json", body)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := awid.ReadAllBounded(resp.Body, awid.MaxResponseSize)
	if err != nil {
		return nil, 0, fmt.Errorf("read connect response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		refusal := fmt.Errorf("POST /v1/connect returned %d: %s", resp.StatusCode, awid.SanitizeErrorText(string(data)))
		var answer struct {
			Detail struct {
				Code string `json:"code"`
			} `json:"detail"`
		}
		wait, hinted := streampolicy.RetryAfterWait(resp.Header.Get("Retry-After"), time.Now())
		if resp.StatusCode == http.StatusServiceUnavailable && hinted && wait <= 10*time.Second &&
			json.Unmarshal(data, &answer) == nil && answer.Detail.Code == "standing_unavailable" {
			return nil, wait, refusal
		}
		return nil, 0, refusal
	}
	var result connectResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, 0, fmt.Errorf("decode connect response: %w", err)
	}
	return &result, 0, nil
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
	return fmt.Sprintf("Connected %s to %s as %s (workspace %s)\n", out.TeamID, out.AwebURL, termtext.Line(out.Alias), firstNonEmpty(out.WorkspaceID, "-"))
}
