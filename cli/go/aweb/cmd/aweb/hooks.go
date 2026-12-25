package main

// hooks is aw's hook-binding command family (cli/go/cmd/aw/hooks.go:1-441 at
// 4ee549559b) on the standing home: a member reads the team's hook bindings,
// and the team owner activates or revokes one with an aweb.owner-act/1 act
// signed by the team's controller key. What the standing home changes:
//   - the server, the team and the member's signature are the selected
//     home's one locked reading (signedTeamClient), and the act's audience is
//     that reading's service, never AWEB_URL;
//   - the team's controller key is the one the selected home holds at
//     team-keys/, or the one --founder-home's founding retained, chosen and
//     checked against the team namespace's _awid record as `id team
//     remove-member` chooses it; aw reads ~/.awid/team-keys;
//   - a hosted team is refused before any request: the hosted service holds
//     its key, and this client does not carry that authority;
//   - the owner confirms at a terminal of their own (confirmAtTerminal), so
//     without --yes an agent runtime is refused, as every confirmation of
//     this client is.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// ownerActLifetime is how long an act the CLI signs stays valid: long enough
// to reach the server, well inside the contract's ten-minute bound.
const ownerActLifetime = 5 * time.Minute

func newHooksCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hooks",
		Short: "Read the team's app hook bindings and activate or revoke them as the team owner",
		Long: "Read the team's app hook bindings and activate or revoke them as the team owner.\n" +
			"Activation and revocation are aweb.owner-act/1 acts signed with the team's controller key,\n" +
			"which only the team owner holds.",
	}
	bindingsCmd := &cobra.Command{
		Use:   "bindings <app-id>",
		Short: "List an installed app's hook bindings in the selected team",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			appID, err := installedAppID(args[0])
			if err != nil {
				return err
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			client, signed, err := signedTeamClient(commandContext(cmd), home, selectedTeam(cmd), nil)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(commandContext(cmd), awid.APITimeout())
			defer cancel()
			listed, err := listHookBindings(ctx, client, signed.Membership.TeamID, appID)
			if err != nil {
				return err
			}
			return printOutput(cmd, listed, formatHookBindings)
		},
	}
	cmd.AddCommand(bindingsCmd,
		hookOwnerActCmd("activate", "hook-binding.activate", "Activate a pending hook binding as the team owner",
			"The binding is checked against the app manifest fetched from its origin at its pinned digest."),
		hookOwnerActCmd("revoke", "hook-binding.revoke", "Revoke a pending or active hook binding as the team owner",
			"The act names the binding as the server stores it; the app's origin is not contacted."))
	return cmd
}

// installedAppID is aw's (cli/go/cmd/aw/plugin_uninstall.go:12-21).
var installedAppIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func installedAppID(raw string) (string, error) {
	appID := strings.ToLower(strings.TrimSpace(raw))
	if !installedAppIDPattern.MatchString(appID) {
		return "", usage("app_id_invalid: use the installed app id")
	}
	return appID, nil
}

func hookOwnerActCmd(verb, act, short, subject string) *cobra.Command {
	var yes bool
	var founderHome string
	cmd := &cobra.Command{
		Use:   verb + " <app-id> <binding-id>",
		Short: short,
		Long: short + ".\n" + subject + "\n" +
			"What will be signed is shown before the team's controller key signs it.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			appID, err := installedAppID(args[0])
			if err != nil {
				return err
			}
			return runHookOwnerAct(cmd, act, appID, strings.TrimSpace(args[1]), yes, founderHome)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "Sign without asking for confirmation (what is signed is still shown)")
	addFounderKeyFlag(cmd, &founderHome)
	return cmd
}

type hookBindingsOutput struct {
	TeamID   string        `json:"team_id"`
	Bindings []hookBinding `json:"bindings"`
}

func listHookBindings(ctx context.Context, client *aweb.Client, teamID, appID string) (*hookBindingsOutput, error) {
	var listed hookBindingsOutput
	query := "?team_id=" + url.QueryEscape(teamID) + "&app_id=" + url.QueryEscape(appID)
	if err := client.Get(ctx, "/v1/apps/hook-bindings"+query, &listed); err != nil {
		return nil, fmt.Errorf("read hook bindings: %w", err)
	}
	return &listed, nil
}

func runHookOwnerAct(cmd *cobra.Command, act, appID, bindingID string, yes bool, founderHome string) error {
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	client, signed, err := signedTeamClient(commandContext(cmd), home, selectedTeam(cmd), nil)
	if err != nil {
		return err
	}
	teamID := signed.Membership.TeamID
	audience, err := ownerActAudience(signed.Service.Base)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), awid.APITimeout())
	defer cancel()
	owner, release, err := loadOwnerTeamKey(ctx, home, teamID, founderHome, "hooks "+strings.TrimPrefix(act, "hook-binding."))
	if err != nil {
		return err
	}
	defer release()
	teamKey := owner.key
	listed, err := listHookBindings(ctx, client, teamID, appID)
	if err != nil {
		return err
	}
	var binding *hookBinding
	for i := range listed.Bindings {
		if listed.Bindings[i].BindingID == bindingID {
			binding = &listed.Bindings[i]
		}
	}
	if binding == nil {
		return withErrorCode("binding_not_found", fmt.Errorf("%s has no hook binding %s in team %s", appID, bindingID, teamID))
	}
	live := binding.State == "pending" || (act == "hook-binding.revoke" && binding.State == "active")
	if !live {
		return withErrorCode("binding_not_live", fmt.Errorf("binding %s is %s", binding.BindingID, binding.State))
	}
	var subject map[string]any
	if act == "hook-binding.activate" {
		subject, err = declaredBindingSubject(ctx, client, *binding, reservedRootCommandNames(cmd.Root()))
	} else {
		// Revoking only takes authority away, and an owner needs it most when
		// the app's origin is down or serves something else, so it names the
		// stored binding and never depends on the origin.
		subject, err = hookBindingRowSubject(*binding)
	}
	if err != nil {
		return err
	}
	fields, err := newOwnerAct(act, teamID, audience, teamKey, subject, time.Now())
	if err != nil {
		return err
	}
	// Refuse an act a verifier would refuse before asking the owner to sign it.
	if _, err := awid.OwnerActSigningBytes(fields); err != nil {
		return err
	}
	fmt.Fprint(cmd.ErrOrStderr(), formatHookOwnerAct(fields, *binding))
	if err := confirmOwnerAct(yes); err != nil {
		return err
	}
	signing, signature, err := awid.SignOwnerAct(teamKey, fields)
	if err != nil {
		return err
	}
	verb := strings.TrimPrefix(act, "hook-binding.")
	var result hookBinding
	body := map[string]string{"act": base64.StdEncoding.EncodeToString(signing), "signature": signature}
	// The owner's time reading and confirming the act is not the server's:
	// the delivery has a budget of its own.
	post, cancelPost := context.WithTimeout(commandContext(cmd), awid.APITimeout())
	defer cancelPost()
	if err := client.Post(post, "/v1/apps/hook-bindings/"+url.PathEscape(binding.BindingID)+"/"+verb, body, &result); err != nil {
		return fmt.Errorf("%s hook binding: %w", verb, err)
	}
	return printOutput(cmd, result, func(value any) string {
		b := value.(hookBinding)
		return fmt.Sprintf("Binding %s is %s.\n", b.BindingID, b.State)
	})
}

// declaredBindingSubject is the subject that activates binding, as the
// manifest of the team's installation declares it (installedTeamApp): the
// binding must be that installation's, at the manifest it pins, whatever
// newer version the app also offers.
func declaredBindingSubject(ctx context.Context, client *aweb.Client, binding hookBinding, reserved map[string]bool) (map[string]any, error) {
	app, err := installedTeamApp(ctx, client, binding.TeamID, binding.AppID, reserved)
	switch appmanifest.ErrorCode(err) {
	case appmanifest.CodeVariantDigestMismatch, appmanifest.CodeVariantMismatch, appmanifest.CodeNoSupportedVariant:
		// The code docs/app-registry.md gives a binding whose manifest the app
		// no longer serves.
		return nil, withErrorCode("binding_manifest_mismatch", err)
	}
	if err != nil {
		return nil, err
	}
	if app.Installation.InstallationID != binding.InstallationID || app.Installation.Digest != binding.Digest {
		return nil, withErrorCode("binding_manifest_mismatch", fmt.Errorf("binding %s is for manifest %s, not the %s team %s has installed now; list the bindings again", binding.BindingID, binding.Digest, app.Installation.Digest, binding.TeamID))
	}
	return hookBindingSubject(binding, app.Resolved)
}

// addFounderKeyFlag gives an owner-act command the second source of the
// team's controller key.
func addFounderKeyFlag(cmd *cobra.Command, founderHome *string) {
	cmd.Flags().StringVar(founderHome, "founder-home", "", "Sign with the team key an own-domain founding's home retained")
}

// loadOwnerTeamKey is the team's controller key and its checked registry:
// the custody under which a team owner signs owner acts. It is the key home
// holds at team-keys/ (homeTeamController), or the one founderHome's founding
// retained (founderTeamController), as `id team remove-member` selects it. A
// member without it cannot sign one, and a hosted team's key is the hosted
// service's. release wipes a founding's key and releases its lock.
func loadOwnerTeamKey(ctx context.Context, home standinghome.Home, teamID, founderHome, operation string) (teamController, func(), error) {
	domain, name, err := awid.ParseTeamID(strings.TrimSpace(teamID))
	if err != nil {
		return teamController{}, nil, err
	}
	if isAwebHostedNamespace(domain) {
		return teamController{}, nil, withErrorCode("owner_key_required", fmt.Errorf("team %s is hosted: the hosted service holds its controller key, so this client cannot sign owner acts for it. A hosted team's owner signs them through the hosted service", teamID))
	}
	source := homeTeamController(home, "", operation, teamServiceResolver)
	if strings.TrimSpace(founderHome) != "" {
		source = founderTeamController(founderHome, teamServiceResolver)
	}
	controller, _, release, err := source(ctx, domain, name)
	if errors.Is(err, os.ErrNotExist) {
		return teamController{}, nil, withErrorCode("owner_key_required", fmt.Errorf("only the owner of team %s can sign this, and its controller key is not held in this home. Run it from the owner's home, which holds the team key, or pass --founder-home HOME for the key an own-domain founding retained", teamID))
	}
	if err != nil {
		return teamController{}, nil, err
	}
	return controller, release, nil
}

// newOwnerAct is the unsigned aweb.owner-act/1 for subject, naming the
// team's controller key as its signer, with a fresh nonce.
func newOwnerAct(act, teamID, audience string, teamKey ed25519.PrivateKey, subject map[string]any, now time.Time) (map[string]any, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	issued := now.UTC().Truncate(time.Second)
	return map[string]any{
		"v": 1, "type": "aweb.owner-act", "act": act, "team_id": teamID, "aud": audience,
		"team_key_did": awid.ComputeDIDKey(teamKey.Public().(ed25519.PublicKey)), "subject": subject,
		"issued_at": issued.Format(time.RFC3339), "expires_at": issued.Add(ownerActLifetime).Format(time.RFC3339),
		"nonce": hex.EncodeToString(nonce),
	}, nil
}

// confirmOwnerAct asks the owner to sign what was just shown. Without a
// person at a terminal to ask, only an explicit --yes signs.
func confirmOwnerAct(yes bool) error {
	if yes {
		return nil
	}
	sign, err := confirmAtTerminal("Sign this owner act? [y/N] ")
	if err != nil {
		return refuse("confirmation_required", "there is no person at a terminal to confirm; rerun with --yes to sign what is shown above")
	}
	if !sign {
		return refuse("owner_act_declined", "nothing was signed")
	}
	return nil
}

func formatHookOwnerAct(fields map[string]any, binding hookBinding) string {
	subject := fields["subject"].(map[string]any)
	var b strings.Builder
	fmt.Fprintf(&b, "Owner act %s for team %s\n", fields["act"], fields["team_id"])
	fmt.Fprintf(&b, "  verifier:  %s\n", fields["aud"])
	fmt.Fprintf(&b, "  signer:    %s\n", fields["team_key_did"])
	fmt.Fprintf(&b, "  app:       %s at %s\n", subject["app_id"], subject["origin"])
	if fields["act"] == "hook-binding.activate" {
		fmt.Fprintf(&b, "  manifest:  %s (fetched from the origin and checked)\n", subject["digest"])
	} else {
		fmt.Fprintf(&b, "  manifest:  %s (as the server's binding pins it)\n", subject["digest"])
	}
	fmt.Fprintf(&b, "  binding:   %s, %s of installation %s generation %d\n", subject["binding_id"], subject["kind"], subject["installation_id"], subject["generation"])
	fmt.Fprintf(&b, "  hook:      %s/%d %s\n", subject["catalog_id"], subject["catalog_version"], subject["hook"])
	if binding.Kind == "registration" {
		fmt.Fprintf(&b, "  target:    tool %s, %s %s\n", subject["tool"], subject["method"], subject["path"])
		fmt.Fprintf(&b, "  scopes:    %s\n", joinOwnerActList(subject["scopes"]))
	} else {
		fmt.Fprintf(&b, "  reads:     %s\n", joinOwnerActList(subject["reads"]))
	}
	fmt.Fprintf(&b, "  valid:     %s to %s\n", fields["issued_at"], fields["expires_at"])
	return b.String()
}

func joinOwnerActList(value any) string {
	items, _ := value.([]any)
	if len(items) == 0 {
		return "(none)"
	}
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = fmt.Sprint(item)
	}
	return strings.Join(names, ", ")
}

func formatHookBindings(value any) string {
	listed := value.(*hookBindingsOutput)
	if len(listed.Bindings) == 0 {
		return fmt.Sprintf("No hook bindings in team %s.\n", listed.TeamID)
	}
	var b strings.Builder
	for _, binding := range listed.Bindings {
		fmt.Fprintf(&b, "%s  %-8s %-12s %s/%d %s", binding.BindingID, binding.State, binding.Kind, binding.CatalogID, binding.CatalogVersion, binding.Hook)
		if binding.Kind == "registration" {
			fmt.Fprintf(&b, " -> %s (%s %s) scopes: %s", binding.Tool, binding.Method, binding.Path, strings.Join(binding.Scopes, ", "))
		} else {
			fmt.Fprintf(&b, " reads: %s", strings.Join(binding.Reads, ", "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// hookBinding is one row of the team server's hook bindings, as
// GET /v1/apps/hook-bindings returns it.
type hookBinding struct {
	BindingID      string   `json:"binding_id"`
	Kind           string   `json:"kind"`
	TeamID         string   `json:"team_id"`
	InstallationID string   `json:"installation_id"`
	Generation     int64    `json:"generation"`
	AppID          string   `json:"app_id"`
	Origin         string   `json:"origin"`
	Digest         string   `json:"digest"`
	CatalogID      string   `json:"catalog_id"`
	CatalogVersion int64    `json:"catalog_version"`
	Hook           string   `json:"hook"`
	Tool           string   `json:"tool"`
	Method         string   `json:"method"`
	Path           string   `json:"path"`
	Scopes         []string `json:"scopes"`
	Reads          []string `json:"reads"`
	State          string   `json:"state"`
	EndedBy        string   `json:"ended_by,omitempty"`
	ActivatedAt    string   `json:"activated_at,omitempty"`
	ActiveFrom     string   `json:"active_from,omitempty"`
	RevokedAt      string   `json:"revoked_at,omitempty"`
}

// hookBindingRowSubject is the aweb.owner-act/1 subject naming binding exactly
// as the server stores it, at its pinned digest. Scopes and reads are sorted
// by code point and distinct, as the contract requires.
func hookBindingRowSubject(binding hookBinding) (map[string]any, error) {
	if binding.InstallationID == "" || binding.Generation <= 0 {
		return nil, withErrorCode("installation_identity_required", fmt.Errorf("binding %s has no installation identity yet", binding.BindingID))
	}
	subject := map[string]any{
		"binding_id": binding.BindingID, "installation_id": binding.InstallationID, "generation": binding.Generation,
		"app_id": binding.AppID, "origin": binding.Origin, "digest": binding.Digest, "kind": binding.Kind,
		"catalog_id": binding.CatalogID, "catalog_version": binding.CatalogVersion, "hook": binding.Hook,
	}
	if binding.Kind == "registration" {
		subject["tool"], subject["method"], subject["path"] = binding.Tool, binding.Method, binding.Path
		subject["scopes"] = ownerActList(ownerActNames(binding.Scopes))
	} else {
		subject["reads"] = ownerActList(ownerActNames(binding.Reads))
	}
	return subject, nil
}

// hookBindingSubject is the subject that activates binding: the server's row,
// once the app's digest-pinned manifest is shown to declare exactly that
// binding. The owner grants only what the app declared, never a row that
// disagrees with it.
func hookBindingSubject(binding hookBinding, resolved *appmanifest.Resolved) (map[string]any, error) {
	if binding.InstallationID == "" || binding.Generation <= 0 {
		return nil, withErrorCode("installation_identity_required", fmt.Errorf("binding %s has no installation identity yet", binding.BindingID))
	}
	mismatch := func(format string, args ...any) error {
		return withErrorCode("binding_manifest_mismatch", fmt.Errorf("binding %s: "+format, append([]any{binding.BindingID}, args...)...))
	}
	if resolved.AppID != binding.AppID || resolved.Manifest.App.Origin != binding.Origin {
		return nil, mismatch("the manifest is for %s at %s", resolved.AppID, resolved.Manifest.App.Origin)
	}
	declares := func(id string, version int, hook string) bool {
		return id == binding.CatalogID && int64(version) == binding.CatalogVersion && hook == binding.Hook
	}
	var hooks appmanifest.ResolvedHooks
	if resolved.Hooks != nil {
		hooks = *resolved.Hooks
	}
	switch binding.Kind {
	case "registration":
		for _, reg := range hooks.Registrations {
			if !declares(reg.CatalogID, reg.CatalogVersion, reg.Hook) || reg.Tool != binding.Tool {
				continue
			}
			tool, ok := resolved.Tool(reg.Tool)
			if !ok {
				return nil, mismatch("the manifest declares no tool %s", reg.Tool)
			}
			if tool.Method != binding.Method || tool.Path != binding.Path || !reflect.DeepEqual(ownerActNames(reg.Scopes), ownerActNames(binding.Scopes)) {
				return nil, mismatch("the server's target or scopes differ from the manifest")
			}
			return hookBindingRowSubject(binding)
		}
	case "production":
		for _, prod := range hooks.Productions {
			if !declares(prod.CatalogID, prod.CatalogVersion, prod.Hook) {
				continue
			}
			if !reflect.DeepEqual(ownerActNames(prod.Reads), ownerActNames(binding.Reads)) {
				return nil, mismatch("the server's reads differ from the manifest")
			}
			return hookBindingRowSubject(binding)
		}
	}
	return nil, mismatch("the manifest declares no %s for %s/%d %s", binding.Kind, binding.CatalogID, binding.CatalogVersion, binding.Hook)
}

// ownerActNames sorts names by code point and drops repeats.
func ownerActNames(names []string) []string {
	out := append([]string{}, names...)
	sort.Strings(out)
	distinct := out[:0]
	for i, name := range out {
		if i == 0 || name != out[i-1] {
			distinct = append(distinct, name)
		}
	}
	return distinct
}

func ownerActList(names []string) []any {
	out := make([]any, len(names))
	for i, name := range names {
		out[i] = name
	}
	return out
}

// ownerActAudience is the origin of the aweb server the owner's own
// configuration selects: the one verifier the act is for. Owner acts name
// only https audiences, so a server reached over http cannot verify one.
func ownerActAudience(serverURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid aweb server URL %q", serverURL)
	}
	if u.Scheme != "https" {
		return "", withErrorCode("owner_act_requires_https", fmt.Errorf("owner acts are verified only by an https aweb server; %s is %s", u.Host, u.Scheme))
	}
	audience := "https://" + strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != "443" {
		audience += ":" + port
	}
	return audience, nil
}
