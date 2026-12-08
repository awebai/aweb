package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/foundercli"
	"github.com/spf13/cobra"
)

const (
	cliAuthClientID = "aweb-cli"
	cliAuthScope    = "cli.workspace_team"
	// Retired scope (renamed to cli.workspace_team); kept only to tell users to re-login.
	cliAuthRetiredWorkspaceScope = "cli.personal_workspace"
	cliAuthScopeTeamAdmission    = "cli.team_admission"
	cliAuthScopeOrgCreate        = "cli.org_create"
	cliAuthDefaultScopes         = "cli.workspace_team cli.org_create"
	cliAuthDeviceGrant           = "urn:ietf:params:oauth:grant-type:device_code"
	cliAuthTokenType             = "bearer"
	cliAuthDefaultTimeout        = 10 * time.Minute
)

var (
	cliAuthLoginTimeout time.Duration
	cliAuthScopeFlag    string
)

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Sign in to your aweb account from this CLI",
	Long: "Authenticate this host aw CLI to your aweb account.\n\n" +
		"Credentials are stored only in the host aw config directory, not in workspace or identity homes.",
}

var authLoginCmd = &cobra.Command{
	Use:   "login [ADDRESS]",
	Short: "Sign in with an emailed code, or use the supported device login without ADDRESS",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithTimeout(cmd.Context(), cliAuthLoginTimeout)
		defer cancel()
		if len(args) == 1 {
			if cmd.Flags().Changed("scope") {
				return fmt.Errorf("ADDRESS sign-in uses the founder's scoped identity session; omit the legacy device --scope option")
			}
			cmd.SetContext(ctx)
			return foundercli.RunEmailLogin(cmd, args[0])
		}
		if cmd.Flags().Changed("service") || cmd.Flags().Changed("auth-home") || cmd.Flags().Changed("registry") {
			return fmt.Errorf("Supply ADDRESS with the email sign-in options: aw auth login ADDRESS")
		}
		// No-ADDRESS callers retain the released browser device flow.
		return runAuthLogin(ctx, cmd)
	},
}

var authStatusCmd = &cobra.Command{
	Use:   "status [ADDRESS]",
	Short: "Show host CLI account-auth status without printing tokens",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			return foundercli.RunEmailStatus(cmd, args[0])
		}
		return runAuthStatus(cmd.Context(), cmd)
	},
}

var authLogoutCmd = &cobra.Command{
	Use:   "logout [ADDRESS]",
	Short: "Revoke host CLI account-auth tokens and remove local credentials",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			return foundercli.RunEmailLogout(cmd, args[0])
		}
		return runAuthLogout(cmd.Context(), cmd)
	},
}

func init() {
	foundercli.AddAuthFlags(authLoginCmd)
	foundercli.AddAuthFlags(authStatusCmd)
	foundercli.AddAuthFlags(authLogoutCmd)
	authLoginCmd.Flags().DurationVar(&cliAuthLoginTimeout, "timeout", cliAuthDefaultTimeout, "Maximum time to wait for browser approval")
	authLoginCmd.Flags().StringVar(&cliAuthScopeFlag, "scope", cliAuthDefaultScopes, "CLI authorization scopes (cli.workspace_team cli.org_create by default; cli.team_admission is separate)")
	authStatusCmd.Flags().StringVar(&cliAuthScopeFlag, "scope", cliAuthScope, "CLI authorization scope to inspect")
	authLogoutCmd.Flags().StringVar(&cliAuthScopeFlag, "scope", cliAuthScope, "CLI authorization scope to revoke")
	authCmd.AddCommand(authLoginCmd)
	authCmd.AddCommand(authStatusCmd)
	authCmd.AddCommand(authLogoutCmd)
	authCmd.GroupID = groupIdentity
	rootCmd.AddCommand(authCmd)
	identityHomeNeutralCommandExemptions[authLoginCmd] = struct{}{}
	identityHomeNeutralCommandExemptions[authStatusCmd] = struct{}{}
	identityHomeNeutralCommandExemptions[authLogoutCmd] = struct{}{}
}

type cliAuthConfig struct {
	Issuer       string    `json:"issuer"`
	Resource     string    `json:"resource"`
	Scope        string    `json:"scope"`
	ClientID     string    `json:"client_id"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type cliDeviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	Resource                string `json:"resource"`
	Scope                   string `json:"scope"`
}

type cliTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	Resource     string `json:"resource"`
}

type cliOAuthError struct {
	ErrorCode        string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type cliAuthAudienceError struct {
	Message       string
	RequiredScope string
}

type cliAuthHTTPStatusError struct {
	StatusCode int
	ErrorCode  string
	Detail     string
	Suggestion string
}

func (e *cliAuthAudienceError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func (e *cliAuthHTTPStatusError) Error() string {
	if e == nil {
		return ""
	}
	if strings.TrimSpace(e.ErrorCode) != "" {
		return fmt.Sprintf("auth request failed: http %d: %s", e.StatusCode, strings.TrimSpace(e.ErrorCode))
	}
	if strings.TrimSpace(e.Detail) != "" {
		return fmt.Sprintf("auth request failed: http %d: %s", e.StatusCode, strings.TrimSpace(e.Detail))
	}
	return fmt.Sprintf("auth request failed: http %d", e.StatusCode)
}

func (e *cliOAuthError) Error() string {
	if e == nil {
		return ""
	}
	if strings.TrimSpace(e.ErrorDescription) != "" {
		return fmt.Sprintf("%s: %s", e.ErrorCode, e.ErrorDescription)
	}
	return e.ErrorCode
}

type cliAuthAccount struct {
	ID              string              `json:"id"`
	Handle          string              `json:"handle,omitempty"`
	HumanIdentities []hostedHumanParent `json:"human_identities"`
}

type cliAuthStatusOutput struct {
	Status    string          `json:"status"`
	Issuer    string          `json:"issuer,omitempty"`
	Resource  string          `json:"resource,omitempty"`
	Scope     string          `json:"scope,omitempty"`
	ExpiresAt string          `json:"expires_at,omitempty"`
	Account   *cliAuthAccount `json:"account,omitempty"`
}

func runAuthLogin(ctx context.Context, cmd *cobra.Command) error {
	rawScope := cliAuthScopeFlag
	// Login, status and logout share a flag destination, but login requests a
	// bundle by default. Read this command's default rather than the last flag
	// registration's default when the user omitted --scope.
	if flag := cmd.Flags().Lookup("scope"); flag != nil && !flag.Changed {
		rawScope = flag.DefValue
	}
	scope, err := selectedCLIAuthScopeValue(rawScope)
	if err != nil {
		return err
	}
	issuer, err := resolveCLIAuthIssuer("")
	if err != nil {
		return err
	}
	resource := cliAuthResource(issuer)
	device, err := requestCLIAuthDeviceCode(ctx, issuer, resource, scope)
	if err != nil {
		return err
	}
	if strings.TrimSpace(device.DeviceCode) == "" {
		return errors.New("auth login: server response missing device_code")
	}
	if strings.TrimSpace(device.UserCode) == "" {
		return errors.New("auth login: server response missing user_code")
	}
	if strings.TrimSpace(device.VerificationURIComplete) == "" && strings.TrimSpace(device.VerificationURI) == "" {
		return errors.New("auth login: server response missing verification URI")
	}

	if jsonFlag {
		out := map[string]any{
			"status":                    "pending",
			"client_id":                 cliAuthClientID,
			"resource":                  firstNonEmptyString(device.Resource, resource),
			"scope":                     firstNonEmptyString(device.Scope, scope),
			"user_code":                 device.UserCode,
			"verification_uri":          device.VerificationURI,
			"verification_uri_complete": device.VerificationURIComplete,
			"expires_in":                device.ExpiresIn,
			"interval":                  device.Interval,
		}
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(out); err != nil {
			return err
		}
	} else {
		approval := firstNonEmptyString(device.VerificationURIComplete, device.VerificationURI)
		fmt.Fprintf(cmd.OutOrStdout(), "Open this URL to approve aw CLI login:\n%s\n\nUser code: %s\n", approval, device.UserCode)
	}

	token, err := pollCLIAuthDeviceToken(ctx, issuer, resource, device)
	if err != nil {
		return err
	}
	if err := validateCLIAuthTokenResponse(token, resource, scope); err != nil {
		return err
	}
	cfg := cliAuthConfigFromToken(issuer, resource, scope, token, time.Now().UTC())
	if err := saveCLIAuthConfigForScope(scope, cfg); err != nil {
		return err
	}
	if jsonFlag {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(cliAuthStatusOutput{Status: "authorized", Issuer: issuer, Resource: resource, Scope: scope, ExpiresAt: cfg.ExpiresAt.Format(time.RFC3339)})
	}
	fmt.Fprintln(cmd.OutOrStdout(), "aw CLI login authorized")
	return nil
}

func runAuthStatus(ctx context.Context, cmd *cobra.Command) error {
	scope, err := selectedCLIAuthScope()
	if err != nil {
		return err
	}
	cfg, ok, err := loadCLIAuthConfigForScope(scope)
	if err != nil {
		return err
	}
	if !ok || strings.TrimSpace(cfg.AccessToken) == "" {
		return printCLIAuthStatus(cmd, cliAuthStatusOutput{Status: "missing"})
	}
	if cfg.ClientID != cliAuthClientID || strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.Resource) == "" {
		return printCLIAuthStatus(cmd, cliAuthStatusOutput{Status: "missing"})
	}
	if err := validateStoredCLIAuthAudience(cfg, scope); err != nil {
		return err
	}
	if time.Now().UTC().After(cfg.ExpiresAt) {
		refreshed, refreshErr := refreshCLIAuthToken(ctx, cfg)
		if refreshErr != nil {
			var audienceErr *cliAuthAudienceError
			if errors.As(refreshErr, &audienceErr) {
				return refreshErr
			}
			return printCLIAuthStatus(cmd, cliAuthStatusOutput{Status: "expired", Issuer: cfg.Issuer, Resource: cfg.Resource, Scope: cfg.Scope, ExpiresAt: cfg.ExpiresAt.Format(time.RFC3339)})
		}
		cfg = refreshed
		if err := saveCLIAuthConfigForScope(scope, cfg); err != nil {
			return err
		}
	}
	status, err := requestCLIAuthServerStatus(ctx, cfg)
	if err != nil {
		var oauthErr *cliOAuthError
		if errors.As(err, &oauthErr) && oauthErr.ErrorCode == "expired" {
			return printCLIAuthStatus(cmd, cliAuthStatusOutput{Status: "expired", Issuer: cfg.Issuer, Resource: cfg.Resource, Scope: cfg.Scope, ExpiresAt: cfg.ExpiresAt.Format(time.RFC3339)})
		}
		return err
	}
	if strings.TrimSpace(status.Status) == "" {
		status.Status = "authorized"
	}
	status.Issuer = cfg.Issuer
	status.Resource = cfg.Resource
	status.Scope = cfg.Scope
	status.ExpiresAt = cfg.ExpiresAt.Format(time.RFC3339)
	return printCLIAuthStatus(cmd, status)
}

func runAuthLogout(ctx context.Context, cmd *cobra.Command) error {
	scope, err := selectedCLIAuthScope()
	if err != nil {
		return err
	}
	cfg, ok, err := loadCLIAuthConfigForScope(scope)
	if err != nil {
		return err
	}
	if !ok || (strings.TrimSpace(cfg.AccessToken) == "" && strings.TrimSpace(cfg.RefreshToken) == "") {
		return printCLIAuthStatus(cmd, cliAuthStatusOutput{Status: "missing"})
	}
	var failures []string
	if strings.TrimSpace(cfg.AccessToken) != "" {
		if err := revokeCLIAuthToken(ctx, cfg.Issuer, cfg.AccessToken, "access_token"); err != nil {
			failures = append(failures, "access_token")
		}
	}
	if strings.TrimSpace(cfg.RefreshToken) != "" {
		if err := revokeCLIAuthToken(ctx, cfg.Issuer, cfg.RefreshToken, "refresh_token"); err != nil {
			failures = append(failures, "refresh_token")
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("auth logout: server revocation failed for %s; local credentials were retained", strings.Join(failures, ", "))
	}
	if err := removeCLIAuthConfigForScope(scope); err != nil {
		return err
	}
	return printCLIAuthStatus(cmd, cliAuthStatusOutput{Status: "missing"})
}

func printCLIAuthStatus(cmd *cobra.Command, out cliAuthStatusOutput) error {
	if jsonFlag {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "status: %s\n", out.Status)
	if out.Issuer != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "issuer: %s\n", out.Issuer)
	}
	if out.Resource != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "resource: %s\n", out.Resource)
	}
	if out.Scope != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "scope: %s\n", out.Scope)
	}
	if out.ExpiresAt != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "expires_at: %s\n", out.ExpiresAt)
	}
	if out.Account != nil && strings.TrimSpace(out.Account.ID) != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "account_id: %s\n", strings.TrimSpace(out.Account.ID))
		if strings.TrimSpace(out.Account.Handle) != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "account_handle: %s\n", strings.TrimSpace(out.Account.Handle))
		}
	}
	return nil
}

func requestCLIAuthDeviceCode(ctx context.Context, issuer, resource, scope string) (*cliDeviceAuthorizationResponse, error) {
	values := url.Values{}
	values.Set("client_id", cliAuthClientID)
	values.Set("scope", scope)
	values.Set("resource", resource)
	var out cliDeviceAuthorizationResponse
	if err := postCLIAuthForm(ctx, issuer, "/oauth/device_authorization", values, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func pollCLIAuthDeviceToken(ctx context.Context, issuer, resource string, device *cliDeviceAuthorizationResponse) (*cliTokenResponse, error) {
	interval := device.Interval
	if interval <= 0 {
		interval = 1
	}
	for {
		values := url.Values{}
		values.Set("grant_type", cliAuthDeviceGrant)
		values.Set("client_id", cliAuthClientID)
		values.Set("device_code", device.DeviceCode)
		values.Set("resource", resource)
		var token cliTokenResponse
		err := postCLIAuthForm(ctx, issuer, "/oauth/token", values, "", &token)
		if err == nil {
			return &token, nil
		}
		var oauthErr *cliOAuthError
		if !errors.As(err, &oauthErr) {
			return nil, err
		}
		switch oauthErr.ErrorCode {
		case "authorization_pending":
			// wait below
		case "slow_down":
			interval += 5
		case "access_denied":
			return nil, errors.New("auth login denied by browser approval")
		case "expired_token":
			return nil, errors.New("auth login device code expired")
		case "invalid_grant", "invalid_client", "invalid_target", "invalid_scope":
			return nil, fmt.Errorf("auth login failed: %s", oauthErr.ErrorCode)
		default:
			return nil, fmt.Errorf("auth login failed: %s", oauthErr.ErrorCode)
		}
		timer := time.NewTimer(time.Duration(interval) * time.Second)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, errors.New("auth login timed out waiting for browser approval")
		case <-timer.C:
		}
	}
}

func refreshCLIAuthToken(ctx context.Context, cfg cliAuthConfig) (cliAuthConfig, error) {
	if strings.TrimSpace(cfg.RefreshToken) == "" {
		return cfg, errors.New("missing refresh token")
	}
	values := url.Values{}
	values.Set("grant_type", "refresh_token")
	values.Set("client_id", cliAuthClientID)
	values.Set("refresh_token", cfg.RefreshToken)
	values.Set("resource", cfg.Resource)
	var token cliTokenResponse
	if err := postCLIAuthForm(ctx, cfg.Issuer, "/oauth/token", values, "", &token); err != nil {
		return cfg, err
	}
	if err := validateCLIAuthTokenResponse(&token, cfg.Resource, cfg.Scope); err != nil {
		return cfg, err
	}
	return cliAuthConfigFromToken(cfg.Issuer, cfg.Resource, cfg.Scope, &token, time.Now().UTC()), nil
}

func revokeCLIAuthToken(ctx context.Context, issuer, token, hint string) error {
	values := url.Values{}
	values.Set("client_id", cliAuthClientID)
	values.Set("token", token)
	if strings.TrimSpace(hint) != "" {
		values.Set("token_type_hint", hint)
	}
	return postCLIAuthForm(ctx, issuer, "/oauth/revoke", values, "", nil)
}

func requestCLIAuthServerStatus(ctx context.Context, cfg cliAuthConfig) (cliAuthStatusOutput, error) {
	var out cliAuthStatusOutput
	if err := getCLIAuthJSON(ctx, cfg.Issuer, "/api/v1/cli-auth/status", cfg.AccessToken, &out); err != nil {
		return cliAuthStatusOutput{}, err
	}
	return out, nil
}

func postCLIAuthForm(ctx context.Context, issuer, path string, values url.Values, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(issuer, "/")+path, strings.NewReader(values.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(bearer) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	}
	return doCLIAuthJSON(req, out, issuer)
}

func getCLIAuthJSON(ctx context.Context, issuer, path, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(bearer) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	}
	return doCLIAuthJSON(req, out, issuer)
}

func doCLIAuthJSON(req *http.Request, out any, issuer string) error {
	return executeCLIJSON(cliJSONRequest{Request: req, Output: out, Issuer: issuer, Errors: cliResponseOAuthErrors})
}

type cliResponseErrorPolicy uint8

const (
	cliResponseOAuthErrors cliResponseErrorPolicy = iota
	cliResponseHTTPStatus
)

type cliJSONRequest struct {
	Request *http.Request
	Output  any
	Issuer  string
	Errors  cliResponseErrorPolicy
}

// executeCLIJSON keeps complete OAuth refusals distinct from owner-principal
// HTTP failures. An incomplete body is never a successful result or sufficient
// evidence to replace credentials (docs/identity.md §Hosted organization setup).
func executeCLIJSON(input cliJSONRequest) error {
	if input.Request == nil {
		return errors.New("CLI JSON request is missing")
	}
	if input.Errors != cliResponseOAuthErrors && input.Errors != cliResponseHTTPStatus {
		return errors.New("CLI response error policy is unknown")
	}
	client := &http.Client{Timeout: awid.APITimeout(), Transport: awid.NewAPITransport()}
	resp, err := awid.DoServerRequestWithTimeout(client, input.Request, input.Issuer, awid.APITimeout())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := awid.ReadAllBounded(resp.Body, awid.MaxResponseSize)
	if err != nil {
		readErr := fmt.Errorf("read CLI authentication response: %w", err)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return errors.Join(&cliAuthHTTPStatusError{StatusCode: resp.StatusCode}, readErr)
		}
		return readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var oauthErr cliOAuthError
		if input.Errors == cliResponseOAuthErrors {
			if err := json.Unmarshal(data, &oauthErr); err == nil && strings.TrimSpace(oauthErr.ErrorCode) != "" {
				return &oauthErr
			}
			if resp.StatusCode == http.StatusUnauthorized {
				return &cliOAuthError{ErrorCode: "expired", ErrorDescription: "stored CLI access token is not authorized"}
			}
		}
		return cliAuthHTTPStatusErrorFromResponse(resp.StatusCode, data)
	}
	if input.Output == nil || len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	return json.Unmarshal(data, input.Output)
}

func cliAuthHTTPStatusErrorFromResponse(statusCode int, data []byte) error {
	httpErr := &cliAuthHTTPStatusError{StatusCode: statusCode}
	var doc struct {
		Code       string          `json:"code"`
		Error      string          `json:"error"`
		Suggestion string          `json:"suggestion"`
		Detail     json.RawMessage `json:"detail"`
	}
	if json.Unmarshal(data, &doc) == nil {
		httpErr.ErrorCode = firstNonEmptyString(doc.Code, doc.Error)
		httpErr.Suggestion = doc.Suggestion
		if len(doc.Detail) > 0 {
			var detailString string
			if json.Unmarshal(doc.Detail, &detailString) == nil {
				httpErr.Detail = strings.TrimSpace(detailString)
				if httpErr.ErrorCode == "" {
					httpErr.ErrorCode = strings.TrimSpace(detailString)
				}
			} else {
				var detailObject struct {
					Code    string `json:"code"`
					Error   string `json:"error"`
					Message string `json:"message"`
					Detail  string `json:"detail"`
				}
				if json.Unmarshal(doc.Detail, &detailObject) == nil {
					httpErr.ErrorCode = firstNonEmptyString(httpErr.ErrorCode, detailObject.Code, detailObject.Error)
					httpErr.Detail = firstNonEmptyString(detailObject.Message, detailObject.Detail)
				}
			}
		}
	}
	return httpErr
}

func cliAuthErrorCode(err error) string {
	var oauthErr *cliOAuthError
	if errors.As(err, &oauthErr) {
		return strings.TrimSpace(oauthErr.ErrorCode)
	}
	var httpErr *cliAuthHTTPStatusError
	if errors.As(err, &httpErr) {
		return strings.TrimSpace(httpErr.ErrorCode)
	}
	return ""
}

func validateCLIAuthTokenResponse(token *cliTokenResponse, expectedResource, expectedScope string) error {
	if token == nil {
		return errors.New("auth token response missing")
	}
	if strings.TrimSpace(token.AccessToken) == "" {
		return errors.New("auth token response missing access_token")
	}
	if strings.TrimSpace(token.RefreshToken) == "" {
		return errors.New("auth token response missing refresh_token")
	}
	if tokenType := strings.ToLower(strings.TrimSpace(token.TokenType)); tokenType != "" && tokenType != cliAuthTokenType {
		return fmt.Errorf("auth token response has unsupported token_type %q", token.TokenType)
	}
	if got := strings.TrimSpace(token.Resource); got != "" && got != expectedResource {
		return &cliAuthAudienceError{Message: fmt.Sprintf("auth token response resource %q does not match CLI resource %q", got, expectedResource)}
	}
	if got := strings.TrimSpace(token.Scope); got != "" && !cliAuthSameScopes(got, expectedScope) {
		return &cliAuthAudienceError{Message: fmt.Sprintf("auth token response scope %q does not match CLI scope %q", got, expectedScope)}
	}
	return nil
}

func validateStoredCLIAuthAudience(cfg cliAuthConfig, expectedScope string) error {
	expectedResource := cliAuthResource(cfg.Issuer)
	if got := strings.TrimSpace(cfg.Resource); got != "" && got != expectedResource {
		return &cliAuthAudienceError{Message: fmt.Sprintf("stored CLI auth resource %q does not match expected CLI resource %q", got, expectedResource)}
	}
	if got := strings.TrimSpace(cfg.Scope); got != "" && !cliAuthContainsScopes(got, expectedScope) {
		if expectedScope == cliAuthScope && got == cliAuthRetiredWorkspaceScope {
			return &cliAuthAudienceError{Message: fmt.Sprintf("stored CLI auth uses the retired default-team scope; run `aw auth login --scope %s` again", cliAuthScope)}
		}
		return &cliAuthAudienceError{Message: fmt.Sprintf("stored CLI auth scope %q does not match expected CLI scope %q", got, expectedScope), RequiredScope: expectedScope}
	}
	return nil
}

func cliAuthConfigFromToken(issuer, resource, scope string, token *cliTokenResponse, now time.Time) cliAuthConfig {
	expiresIn := token.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	return cliAuthConfig{
		Issuer:       issuer,
		Resource:     firstNonEmptyString(token.Resource, resource),
		Scope:        firstNonEmptyString(token.Scope, scope),
		ClientID:     cliAuthClientID,
		AccessToken:  strings.TrimSpace(token.AccessToken),
		RefreshToken: strings.TrimSpace(token.RefreshToken),
		TokenType:    firstNonEmptyString(strings.ToLower(strings.TrimSpace(token.TokenType)), cliAuthTokenType),
		ExpiresAt:    now.Add(time.Duration(expiresIn) * time.Second),
		UpdatedAt:    now,
	}
}

func resolveCLIAuthIssuer(existing string) (string, error) {
	raw := strings.TrimSpace(serverFlag)
	if raw == "" {
		raw = strings.TrimSpace(existing)
	}
	if raw == "" {
		raw = DefaultAwebURL
	}
	return normalizeCLIAuthIssuer(raw)
}

// normalizeCLIAuthIssuer reduces a server name or base URL to the issuer
// origin that CLI logins are stored under.
func normalizeCLIAuthIssuer(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		derived, err := awconfig.DeriveBaseURLFromServerName(raw)
		if err != nil {
			return "", err
		}
		raw = derived
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("invalid auth issuer URL %q", raw)
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	if parsed.Path == "/api" {
		parsed.Path = ""
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func selectedCLIAuthScope() (string, error) {
	return selectedCLIAuthScopeValue(cliAuthScopeFlag)
}

func selectedCLIAuthScopeValue(raw string) (string, error) {
	scope := strings.TrimSpace(raw)
	if scope == "" {
		scope = cliAuthScope
	}
	if cliAuthSameScopes(scope, cliAuthDefaultScopes) {
		return cliAuthDefaultScopes, nil
	}
	switch scope {
	case cliAuthScope, cliAuthScopeTeamAdmission, cliAuthScopeOrgCreate:
		return scope, nil
	default:
		if scope == cliAuthRetiredWorkspaceScope {
			return "", usageError("CLI auth scope was renamed; run `aw auth login --scope %s`", cliAuthScope)
		}
		return "", usageError("unsupported CLI auth scope %q", scope)
	}
}

func cliAuthResource(issuer string) string {
	return strings.TrimRight(issuer, "/") + "/cli"
}

func cliAuthConfigPathForScope(scope string) (string, error) {
	scope = strings.TrimSpace(scope)
	if scope == "" || scope == cliAuthScope || scope == cliAuthScopeOrgCreate || cliAuthSameScopes(scope, cliAuthDefaultScopes) {
		return awconfig.PathInUserState("auth.json")
	}
	if scope == cliAuthScopeTeamAdmission {
		return awconfig.PathInUserState("auth.cli_team_admission.json")
	}
	return "", fmt.Errorf("unsupported CLI auth scope %q", scope)
}

// Scope order is insignificant. Stored bundles may satisfy an existing endpoint
// requiring one member scope; token issuance/refresh must retain the exact set.
func cliAuthContainsScopes(got, required string) bool {
	set := make(map[string]bool)
	for _, scope := range strings.Fields(got) {
		set[scope] = true
	}
	for _, scope := range strings.Fields(required) {
		if !set[scope] {
			return false
		}
	}
	return true
}

func cliAuthSameScopes(a, b string) bool {
	return cliAuthContainsScopes(a, b) && cliAuthContainsScopes(b, a)
}

func loadCLIAuthConfig() (cliAuthConfig, bool, error) {
	return loadCLIAuthConfigForScope(cliAuthScope)
}

func loadCLIAuthConfigForScope(scope string) (cliAuthConfig, bool, error) {
	path, err := cliAuthConfigPathForScope(scope)
	if err != nil {
		return cliAuthConfig{}, false, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cliAuthConfig{}, false, nil
	}
	if err != nil {
		return cliAuthConfig{}, false, err
	}
	var cfg cliAuthConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cliAuthConfig{}, false, fmt.Errorf("read auth config: %w", err)
	}
	return cfg, true, nil
}

func saveCLIAuthConfig(cfg cliAuthConfig) error {
	return saveCLIAuthConfigForScope(cliAuthScope, cfg)
}

func saveCLIAuthConfigForScope(scope string, cfg cliAuthConfig) error {
	path, err := cliAuthConfigPathForScope(scope)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return awid.AtomicWriteFile(path, data)
}

func removeCLIAuthConfigForScope(scope string) error {
	path, err := cliAuthConfigPathForScope(scope)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if dir := filepath.Dir(path); dir != "." {
		_ = os.Chmod(dir, 0o700)
	}
	return nil
}
