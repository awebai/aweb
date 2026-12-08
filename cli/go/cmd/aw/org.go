package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/orgcreate"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

const cliOrganizationsPath = "/api/v1/cli/organizations"

var orgDisplayName string

var orgCmd = &cobra.Command{
	Use: "org", Short: "Create and manage hosted or own-domain organisations",
	Long: "Own-domain: prepare --root-domain DOMAIN offline, then create --root-domain DOMAIN NAME after DNS publication.\n" +
		"Hosted: create NAME uses host CLI authorization, not an agent or team key.\n\n" +
		"For an existing account, propose <username>-<hostname>; for a new account,\n" +
		"propose the hostname. Distro defaults such as omarchy, archlinux and localhost\n" +
		"should go straight to an available suggestion. Confirm the proposed name before\n" +
		"creating it. The server never silently suffixes a requested organization slug.\n" +
		"Use org availability for a read-only plan; it creates no keys or resources.",
	GroupID: groupIdentity,
}

var orgCreateCmd = &cobra.Command{
	Use: "create [--root-domain DOMAIN] NAME", Short: "Create or recover an organization you own",
	Long: orgCmd.Long,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 {
			return usageError("Usage: %s\nSupply NAME, the organisation name, exactly once.", cmd.UseLine())
		}
		return nil
	}, RunE: runOrgCreate,
}

var orgListCmd = &cobra.Command{
	Use: "list", Short: "List organizations where you are an owner or admin",
	Args: cobra.NoArgs, RunE: runOrgList,
}

var orgAvailabilityCmd = &cobra.Command{
	Use: "availability <slug>", Short: "Check an organization name without creating anything",
	Args: cobra.ExactArgs(1), RunE: runOrgAvailability,
}

type cliOrganization struct {
	ID        string `json:"id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

func init() {
	orgCreateCmd.Flags().StringVar(&orgDisplayName, "name", "", "Optional organization display name")
	orgCmd.AddCommand(orgCreateCmd, orgPrepareCmd, orgListCmd, orgAvailabilityCmd)
	addFounderFlags(orgCreateCmd, true)
	addFounderFlags(orgPrepareCmd, false)
	rootCmd.AddCommand(orgCmd)
	for _, cmd := range []*cobra.Command{orgCreateCmd, orgPrepareCmd, orgListCmd, orgAvailabilityCmd} {
		identityHomeNeutralCommandExemptions[cmd] = struct{}{}
	}
}

func requireOrgCLIAuth(ctx context.Context) (cliAuthConfig, cliAuthAccount, error) {
	// Keep host-human authority separate from workspace identities. The shared
	// loader checks audience/client, refreshes that same token and checks account.
	cfg, account, err := requireCLIAuthForScope(ctx, cliAuthScopeOrgCreate, "aw auth login")
	if err != nil {
		var audience *cliAuthAudienceError
		if errors.As(err, &audience) && audience.RequiredScope == cliAuthScopeOrgCreate {
			return cliAuthConfig{}, cliAuthAccount{}, &cliAuthHTTPStatusError{
				StatusCode: 403, ErrorCode: "cli_auth_relogin_required",
				Detail: "This CLI authorization does not include cli.org_create; run aw auth login again.",
			}
		}
		return cliAuthConfig{}, cliAuthAccount{}, err
	}
	return cfg, account, nil
}

func orgCommandError(cmd *cobra.Command, err error) error {
	code, message, suggestion := cliAuthErrorCode(err), err.Error(), ""
	var status *cliAuthHTTPStatusError
	if errors.As(err, &status) {
		suggestion = status.Suggestion
		if status.Detail != "" {
			message = status.Detail
		}
	}
	if code == "org_slug_taken" {
		message = "Organization slug is unavailable; confirm another name before creating it."
	}
	if jsonFlag {
		if code == "" {
			code = "request_failed"
		}
		out := map[string]any{"code": code, "message": message}
		if status != nil {
			out["http_status"] = status.StatusCode
		}
		if suggestion != "" {
			out["suggestion"] = suggestion
		}
		if writeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(out); writeErr != nil {
			return writeErr
		}
	}
	if suggestion != "" {
		message += " Suggested slug: " + suggestion
	}
	return usageError("%s: %s", firstNonEmptyString(code, "org_request_failed"), message)
}

func runOrgCreate(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("root-domain") {
		return runFounderCreate(cmd, args[0])
	}
	for _, flag := range []string{"registry", "home", "controller-key", "founder-key", "admin-key", "founder-id", "prove-human"} {
		if cmd.Flags().Changed(flag) {
			return usageError("--%s requires --root-domain DOMAIN; hosted creation uses your account login", flag)
		}
	}
	ctx, cancel := commandAPIContext(cmd)
	cfg, _, err := requireOrgCLIAuth(ctx)
	cancel()
	if err != nil {
		return orgCommandError(cmd, err)
	}
	slug := strings.ToLower(strings.TrimSpace(args[0]))
	if slug == "" {
		return usageError("organization slug is required")
	}
	for {
		request := struct {
			Slug string `json:"slug"`
			Name string `json:"name,omitempty"`
		}{slug, strings.TrimSpace(orgDisplayName)}
		var out cliOrganization
		ctx, cancel = commandAPIContext(cmd)
		err = postCLIAuthJSON(ctx, cfg.Issuer, cliOrganizationsPath, cfg.AccessToken, request, &out)
		cancel()
		if err == nil {
			if out.ID == "" || out.Slug != slug || out.Namespace == "" {
				return orgCommandError(cmd, errors.New("organization response does not match the requested slug"))
			}
			if jsonFlag {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Organization: %s\nName: %s\nNamespace: %s\n", out.Slug, out.Name, out.Namespace)
			return err
		}
		var status *cliAuthHTTPStatusError
		if !errors.As(err, &status) || status.ErrorCode != "org_slug_taken" || status.Suggestion == "" || jsonFlag || !readerIsTerminal(cmd.InOrStdin()) {
			return orgCommandError(cmd, err)
		}
		choice, promptErr := promptStringWithIO("Slug unavailable. Confirm the suggestion or type another slug", status.Suggestion, cmd.InOrStdin(), cmd.ErrOrStderr())
		if promptErr != nil {
			return promptErr
		}
		slug = strings.ToLower(strings.TrimSpace(choice))
		if slug == "" {
			return orgCommandError(cmd, err)
		}
	}
}

func runOrgList(cmd *cobra.Command, _ []string) error {
	ctx, cancel := commandAPIContext(cmd)
	defer cancel()
	cfg, _, err := requireOrgCLIAuth(ctx)
	if err != nil {
		return orgCommandError(cmd, err)
	}
	var out struct {
		Organizations []cliOrganization `json:"organizations"`
	}
	if err := getCLIAuthJSON(ctx, cfg.Issuer, cliOrganizationsPath, cfg.AccessToken, &out); err != nil {
		return orgCommandError(cmd, err)
	}
	if jsonFlag {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	for _, org := range out.Organizations {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", org.Slug, org.Name, org.Namespace)
	}
	return nil
}

func runOrgAvailability(cmd *cobra.Command, args []string) error {
	ctx, cancel := commandAPIContext(cmd)
	defer cancel()
	cfg, _, err := requireOrgCLIAuth(ctx)
	if err != nil {
		return orgCommandError(cmd, err)
	}
	var out struct {
		Available  bool    `json:"available"`
		Suggestion *string `json:"suggestion"`
	}
	path := cliOrganizationsPath + "/availability?slug=" + url.QueryEscape(strings.TrimSpace(args[0]))
	if err := getCLIAuthJSON(ctx, cfg.Issuer, path, cfg.AccessToken, &out); err != nil {
		return orgCommandError(cmd, err)
	}
	if jsonFlag {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Available: %t\n", out.Available)
	if out.Suggestion != nil {
		fmt.Fprintf(cmd.OutOrStdout(), "Suggestion: %s\n", *out.Suggestion)
	}
	return nil
}

// The human grants organization authority; the returned invitation grants a
// separate admission. This command never enrolls or substitutes an agent key.
func runOrgTeamCreate(cmd *cobra.Command, name string) error {
	org, _ := cmd.Flags().GetString("org")
	org, name = strings.TrimSpace(org), strings.ToLower(strings.TrimSpace(name))
	if org == "" || name == "" {
		return usageError("--org and a team name are required")
	}
	for _, incompatible := range []string{"byot", "namespace", "registry", "service", "alias", "username", "home", "runtime", "library-url", "agent", "profile", "blueprint", "team"} {
		if cmd.Flags().Changed(incompatible) {
			return usageError("--%s cannot be combined with --org; chosen-org creation returns an invite without creating a local workspace", incompatible)
		}
	}
	var creation *awid.IDCreationIntent
	named, _ := cmd.Flags().GetString("first-agent-name")
	if cmd.Flags().Changed("first-agent-name") || cmd.Flags().Changed("first-agent-local") || cmd.Flags().Changed("first-agent-global") {
		if strings.TrimSpace(named) == "" {
			return usageError("--first-agent-name is required for a named creation invitation")
		}
		normalized, err := normalizeIDCreateName(strings.TrimSpace(named))
		if err != nil {
			return err
		}
		scope, err := resolveTeamHumanCreateFirstAgentScope()
		if err != nil {
			return err
		}
		creation = &awid.IDCreationIntent{Name: normalized, IdentityScope: scope}
	}
	requestID, _ := cmd.Flags().GetString("request-id")
	requestID = strings.TrimSpace(requestID)
	if cmd.Flags().Changed("request-id") {
		if !regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(requestID) {
			return usageError("--request-id must be a UUID")
		}
	} else {
		var err error
		requestID, err = awid.GenerateUUID4()
		if err != nil {
			return err
		}
	}
	ctx, cancel := commandAPIContext(cmd)
	defer cancel()
	cfg, _, err := requireOrgCLIAuth(ctx)
	if err != nil {
		return orgCommandError(cmd, err)
	}
	displayName, _ := cmd.Flags().GetString("display-name")
	request := struct {
		Creation    *awid.IDCreationIntent `json:"creation,omitempty"`
		Org         string                 `json:"org"`
		Name        string                 `json:"name"`
		DisplayName string                 `json:"display_name,omitempty"`
		RequestID   string                 `json:"request_id"`
	}{creation, org, name, strings.TrimSpace(displayName), requestID}
	var out hostedSiblingOutput
	if err := postCLIAuthJSON(ctx, cfg.Issuer, "/api/v1/cli/teams", cfg.AccessToken, request, &out); err != nil {
		return orgCommandError(cmd, fmt.Errorf("team create (request_id=%s; replay with the same --request-id and parameters): %w", requestID, err))
	}
	domain, returnedName, parseErr := awid.ParseTeamID(out.CanonicalTeamID)
	if parseErr != nil || returnedName != name || domain != out.Namespace || out.TeamID == "" || out.ServerURL == "" || (!out.Reused && out.Token == "") {
		return orgCommandError(cmd, errors.New("hosted team response does not match the requested team"))
	}
	out.RequestID, out.ServiceTeamID, out.TeamID = requestID, out.TeamID, out.CanonicalTeamID
	if jsonFlag {
		// The existing sibling endpoint still requires token. Only this endpoint
		// supports a consumed-invite replay, which must omit it entirely.
		data, err := json.Marshal(out)
		if err != nil {
			return err
		}
		var result map[string]any
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
		if out.Token == "" {
			delete(result, "token")
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Team: %s\nService: %s\nRequest ID: %s\n", out.TeamID, out.ServerURL, requestID)
	if out.Token == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Team reused; invitation already consumed; no new admission.")
		return nil
	}
	showToken, _ := cmd.Flags().GetBool("show-token")
	if showToken {
		fmt.Fprintf(cmd.OutOrStdout(), "Token: %s\n", out.Token)
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "Invite token hidden; use --json or --show-token to print it.")
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Caller is not enrolled. Accept the invite into a fresh identity home.")
	return nil
}

var orgPrepareCmd = &cobra.Command{
	Use: "prepare --root-domain DOMAIN", Short: "Prepare protected founder keys offline and print the DNS record",
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		o, err := founderOptions(cmd, "")
		if err != nil {
			return err
		}
		out, err := orgcreate.Prepare(o)
		return founderAnswer(cmd, out, err)
	},
}

func addFounderFlags(cmd *cobra.Command, create bool) {
	cmd.Flags().String("root-domain", "", "Exact own-domain namespace; no hosted login is required")
	cmd.Flags().String("registry", "", "Registry origin (prepare defaults to "+orgcreate.DefaultFounderRegistry+"; create checks saved/DNS selection)")
	cmd.Flags().String("home", "", "Protected founder setup directory (default .aweb-founder/DOMAIN)")
	if create {
		cmd.Flags().String("controller-key", "", "Protected Ed25519 PEM namespace-controller key file (direct create)")
		cmd.Flags().String("founder-key", "", "Protected Ed25519 PEM founder-subject key file (direct create)")
		cmd.Flags().String("admin-key", "", "Protected Ed25519 PEM initial admin-team key file (direct create)")
		cmd.Flags().String("founder-id", "", "Fresh founder did:aw matching --founder-key (otherwise derived)")
		cmd.Flags().Bool("prove-human", false, "Require creation-time authenticator evidence; refuse explicitly when unavailable")
	}
}
func founderOptions(cmd *cobra.Command, name string) (orgcreate.Options, error) {
	get := func(flag string) string { s, _ := cmd.Flags().GetString(flag); return s }
	o := orgcreate.Options{Domain: get("root-domain"), Name: name, Registry: get("registry"), Home: get("home"), ControllerKey: get("controller-key"), FounderKey: get("founder-key"), AdminKey: get("admin-key"), FounderID: get("founder-id")}
	o.ProveHuman, _ = cmd.Flags().GetBool("prove-human")
	if strings.TrimSpace(o.Domain) == "" {
		return o, usageError("--root-domain DOMAIN is required for own-domain founding")
	}
	if identityHomeFlag != "" {
		return o, usageError("--identity-home selects an acting identity; use --home for the fresh founder setup")
	}
	if cmd.Flags().Changed("name") {
		return o, usageError("Supply the organisation name as NAME, without --name, on the own-domain path")
	}
	resolved, err := orgcreate.ResolveOptions(o)
	if err != nil {
		return o, err
	}
	if err := ensureFounderHomeGitignored(resolved.Home); err != nil {
		return o, err
	}
	return resolved, nil
}

// Reuse the existing private-home exclusion owner before creating any signer.
// Walk to an existing ancestor so a fresh nested home still finds its worktree.
func ensureFounderHomeGitignored(home string) error {
	probe := home
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return nil
		}
		probe = parent
	}
	// Establish the no-worktree neighbour by a readable filesystem walk, not
	// by treating a missing/broken Git executable as a negative answer.
	physical, err := filepath.EvalSymlinks(probe)
	if err != nil {
		return fmt.Errorf("inspect founder repository context: %w", err)
	}
	hasRepo := false
	for at := physical; ; at = filepath.Dir(at) {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			hasRepo = true
			break
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect founder repository context: %w", err)
		}
		if filepath.Dir(at) == at {
			break
		}
	}
	explicitGit := strings.TrimSpace(os.Getenv("GIT_DIR"))+strings.TrimSpace(os.Getenv("GIT_WORK_TREE"))+strings.TrimSpace(os.Getenv("GIT_COMMON_DIR")) != ""
	if !hasRepo && !explicitGit {
		return nil
	}
	// Git supplies worktree membership and its own relative spelling. Comparing
	// an as-yet nonexistent home to a physical root fails on case-insensitive
	// filesystems and on logical PWD spellings.
	if strings.ContainsAny(probe+home, "\r\n") {
		return usageError("Choose a founder home without newline characters")
	}
	answer, err := exec.Command("git", "-C", probe, "rev-parse", "--show-toplevel", "--show-prefix").Output()
	if err != nil {
		return fmt.Errorf("Cannot establish founder-home Git exclusion; repair Git or choose a confirmed outside-worktree home: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(answer), "\n"), "\n")
	if len(lines) != 2 || lines[0] == "" {
		return usageError("Git could not establish the private founder-home path; choose --home outside this worktree")
	}
	repo, prefix := lines[0], lines[1]
	tail, err := filepath.Rel(probe, home)
	if err != nil {
		return err
	}
	rel := filepath.Clean(filepath.Join(prefix, tail))
	if rel == "." {
		return usageError("The founder home cannot be the Git worktree root; choose a private --home directory")
	}
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return usageError("Git reported a worktree but the founder home could not be safely excluded; choose --home outside it")
	}
	gitHome := filepath.Join(repo, rel)
	tracked, err := exec.Command("git", "-C", repo, "ls-files", "-z", "--", rel).Output()
	if err != nil {
		return err
	}
	if len(tracked) > 0 {
		return usageError("The selected founder home contains tracked files; choose an untracked private --home before preparing keys")
	}
	if err := ensureTeamAddHomeGitignored(repo, gitHome); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", rel+"/").Run(); err != nil {
		return usageError("The founder home could not be excluded from Git; choose a private --home outside the worktree")
	}
	return nil
}
func runFounderCreate(cmd *cobra.Command, name string) error {
	o, err := founderOptions(cmd, name)
	if err != nil {
		return err
	}
	out, err := orgcreate.Create(cmd.Context(), o)
	return founderAnswer(cmd, out, err)
}
func founderAnswer(cmd *cobra.Command, out orgcreate.Result, err error) error {
	if err != nil {
		var refusal *orgcreate.Error
		out.Status = "failed"
		out.Code = "founding_unavailable"
		out.Message = err.Error()
		if errors.As(err, &refusal) {
			out.Code = refusal.Code
			out.Message = refusal.Message
		}
		if strings.Contains(out.Code, "conflict") || out.Code == "organisation_already_founded" {
			out.Status = "conflict"
		}
		if out.Code == "proof_unavailable" || out.Code == "founding_in_progress" {
			out.Status = "pending"
		}
	}
	if jsonFlag {
		if e := json.NewEncoder(cmd.OutOrStdout()).Encode(out); e != nil {
			return e
		}
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", out.Status, out.Message)
		if out.DNS.Name != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "DNS TXT %s\n%s\nFinish: %s\n", out.DNS.Name, out.DNS.Value, out.FinishCommand)
		}
	}
	if err != nil {
		return usageError("%s: %s", out.Code, out.Message)
	}
	return nil
}
