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
	"slices"
	"strconv"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The app family's install, update and read-back: aw's manifest install and
// update (cli/go/cmd/aw/plugin.go:176-209, 313-358, 606-773), its team registration
// (app_events.go:20-131) and its list (plugin.go:159-169, 404-475;
// app_installation_approval.go:110-180). What differs from aw:
//   - the store is the standing home's own (app_store.go), written under the
//     home's lock, which no network request is made under;
//   - every install is the resident's, through the home's standing team
//     client, so it always registers the installation and approves it;
//   - --dev-origin, executable plugins and the install from a shell with no
//     identity are not carried (docs/design/aweb-cli.md section 2.4).

func newPluginCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "plugin",
		Short: "Install, list, update, remove and uninstall the apps of a team and its agents",
	}
	cmd.AddCommand(newPluginInstallCommand(), newPluginListCommand(), newPluginInstalledCommand(), newPluginUpdateCommand(), newPluginRemoveCommand(), newPluginUninstallCommand())
	return cmd
}

// newPluginUpdateCommand is aw's (cli/go/cmd/aw/plugin.go:71-76, 152).
func newPluginUpdateCommand() *cobra.Command {
	var grantScopes []string
	var identity bool
	var confirmDigest string
	cmd := &cobra.Command{
		Use:   "update <app>",
		Short: "Update an installed manifest app",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var selected []string
			if cmd.Flags().Changed("grant-scope") {
				selected = append([]string{}, grantScopes...)
			}
			if identity {
				if selected != nil {
					return usage("--grant-scope has no part in an identity update: it grants nothing")
				}
				return runIdentityUpdate(cmd, strings.TrimSpace(args[0]), strings.TrimSpace(confirmDigest))
			}
			if cmd.Flags().Changed("confirm-digest") {
				return usage("--confirm-digest confirms an identity update: pass --identity")
			}
			return runPluginUpdate(cmd, strings.TrimSpace(args[0]), selected)
		},
	}
	cmd.Flags().StringSliceVar(&grantScopes, "grant-scope", nil, "Explicitly select granted scopes (default: preserve existing grants, dropping removed scopes)")
	cmd.Flags().BoolVar(&identity, "identity", false, "Update the app installed for this identity with no team")
	cmd.Flags().StringVar(&confirmDigest, "confirm-digest", "", "With --identity, replace the installed manifest with the fetched one of exactly this digest")
	return cmd
}

func newPluginInstallCommand() *cobra.Command {
	var grantScopes []string
	var identity bool
	var human, humanDomain string
	cmd := &cobra.Command{
		Use:   "install <origin>",
		Short: "Install an app for a team, so that its agents can use it",
		Long: "Install an app for a team, so that its agents can use it. origin is the address\n" +
			"that the app is served at.\n\n" +
			"With --human DID --human-domain D, or signed in on this machine with no home\n" +
			"selected, the person installs it for the team of --team, or their active one:\n" +
			"the command shows what the app can do and asks once.\n" +
			"Else the selected home does, and approves the app for itself. The team's service\n" +
			"decides who may: in an organization its administrators, unless its file gives\n" +
			"apps.install to another team.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var selected []string
			if cmd.Flags().Changed("grant-scope") {
				selected = append([]string{}, grantScopes...)
			}
			if identity {
				if personRequested(cmd) {
					return usage("--identity installs for the selected home's own identity: leave out --human and --human-domain")
				}
				return runIdentityInstall(cmd, strings.TrimSpace(args[0]), selected)
			}
			person, err := installingPerson(cmd)
			if err != nil {
				return err
			}
			if person != nil {
				return installForTeam(cmd, person, strings.TrimSpace(args[0]), selected)
			}
			return runPluginInstall(cmd, strings.TrimSpace(args[0]), selected)
		},
	}
	cmd.Flags().StringSliceVar(&grantScopes, "grant-scope", nil, "Grant only these requested scopes (repeat or comma-separate; default: all requested scopes). As a person: your yes in a script, where nobody can be asked; it must name all that the app asks for, and at a terminal you are asked all the same")
	cmd.Flags().BoolVar(&identity, "identity", false, "Install the app's identity tools for this identity, with no team")
	addPersonFlags(cmd, &human, &humanDomain, "Install")
	return cmd
}

// pluginProvenance is aw's provenance record (cli/go/cmd/aw/plugin.go:100-117)
// without the fields only a --dev-origin rewrite or an executable plugin set.
type pluginProvenance struct {
	RegisteredInstallationID string `json:"registered_installation_id,omitempty"`
	RegisteredGeneration     int64  `json:"registered_generation,omitempty"`
	RegisteredDigest         string `json:"registered_digest,omitempty"`
	RegisteredTeam           string `json:"registered_team,omitempty"`
	RegisteredServer         string `json:"registered_server,omitempty"`
	AppName                  string `json:"app_name"`
	AppID                    string `json:"app_id,omitempty"`
	ManifestVersion          string `json:"manifest_version,omitempty"`
	AppVersion               string `json:"app_version,omitempty"`
	Origin                   string `json:"origin,omitempty"`
	Source                   string `json:"source,omitempty"`
	ManifestURL              string `json:"manifest_url,omitempty"`
	Digest                   string `json:"digest,omitempty"`
	InstalledAt              string `json:"installed_at,omitempty"`
	UpdatedAt                string `json:"updated_at,omitempty"`
}

type pluginInstallOutput struct {
	IdentityHome            string            `json:"identity_home,omitempty"`
	ExistingGrantsUnchanged bool              `json:"existing_grants_unchanged,omitempty"`
	GrantRefreshCommand     []string          `json:"grant_refresh_command,omitempty"`
	ActiveGrants            *int              `json:"active_grants,omitempty"`
	GrantCheckError         string            `json:"grant_check_error,omitempty"`
	Approved                bool              `json:"approved,omitempty"`
	Name                    string            `json:"name"`
	Path                    string            `json:"path"`
	Provenance              *pluginProvenance `json:"provenance,omitempty"`
}

func pluginStoreDir(home string) string { return filepath.Join(home, pluginsDir) }

func manifestPluginDir(home, name string) string {
	return filepath.Join(pluginStoreDir(home), name)
}

func manifestPluginManifestPath(home, name string) string {
	return filepath.Join(manifestPluginDir(home, name), "manifest.json")
}

func manifestPluginProvenancePath(home, name string) string {
	return filepath.Join(manifestPluginDir(home, name), "provenance.json")
}

// isManifestInstallSource is aw's (cli/go/cmd/aw/plugin.go:591-594).
func isManifestInstallSource(source string) bool {
	u, err := url.Parse(strings.TrimSpace(source))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https")
}

// residentHome is the selected standing home, refused when it is a grant
// seat: a grant cannot install, update or remove apps, as in aw
// (cli/go/cmd/aw/app_approvals.go:123-128).
func residentHome(cmd *cobra.Command) (standinghome.Home, error) {
	home, err := resolveHome(cmd)
	if err == nil && home.State == standinghome.StateGrantSeat {
		return home, refuse("app_management_denied", "app_management_denied: grant seats cannot install, update or remove apps. Ask the resident owner to repeat this command with --identity-home <resident standing home>. Keep the same resident identity; do not copy keys into the grant seat")
	}
	return selectedHome(cmd)
}

func runPluginInstall(cmd *cobra.Command, source string, selectedScopes []string) error {
	if !isManifestInstallSource(source) {
		return refuse("executable_plugin_refused", "executable_plugin_refused: aweb installs only manifest apps, from an http(s) origin")
	}
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	return installManifestApp(cmd, home, source, selectedScopes, "")
}

// runPluginUpdate is aw's (cli/go/cmd/aw/plugin.go:313-358): it refetches an
// installed app's manifest from the source its provenance recorded and
// installs it again, as an update.
func runPluginUpdate(cmd *cobra.Command, name string, selectedScopes []string) error {
	if err := validAppName(name); err != nil {
		return err
	}
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	if _, err := os.Stat(manifestPluginManifestPath(home.Root, name)); err != nil {
		return fmt.Errorf("plugin %q is not an installed manifest app", name)
	}
	provenance, err := loadPluginProvenanceAt(home.Root, name)
	if err != nil {
		return err
	}
	if provenance == nil {
		if identity, err := loadIdentityInstall(home.Root, name); err != nil {
			return err
		} else if identity != nil {
			return usage("%s is installed for this identity with no team: run aweb plugin update %s --identity", name, name)
		}
	}
	if provenance == nil || strings.TrimSpace(provenance.ManifestURL) == "" {
		return fmt.Errorf("plugin %q is missing manifest provenance", name)
	}
	source := strings.TrimSpace(provenance.Source)
	if source == "" {
		source = provenance.ManifestURL
	}
	return installManifestApp(cmd, home, source, selectedScopes, name)
}

// installManifestApp is aw's installManagedManifestPlugin
// (cli/go/cmd/aw/plugin.go:606-773) for a resident: an install when update
// is empty, else an update of the app it names. An update needs this
// resident's approval of the selected team's installation, checked before
// anything is fetched, and the refetched manifest must keep the app's id and
// approved origin.
func installManifestApp(cmd *cobra.Command, home standinghome.Home, source string, selectedScopes []string, update string) error {
	// The catalog is read before any request, so a damaged one refuses with
	// nothing registered on the team.
	catalog, err := loadAppApprovals(home.Root)
	if err != nil {
		return err
	}
	var client *aweb.Client
	var signed standinghome.SignedService
	var approval appInstallationApproval
	if update != "" {
		client, signed, err = signedTeamClient(cmd.Context(), home, selectedTeam(cmd), nil)
		if err != nil {
			return err
		}
		approval = catalog.Installations[signed.Team][update]
		if approval.InstallationID == "" {
			return usage("app_not_approved: install %s to approve it for this resident", update)
		}
	}

	app, err := fetchInstallableApp(cmd, source)
	if err != nil {
		return err
	}
	name, origin, manifest := app.name, app.origin, app.resolved.Manifest
	if update != "" && name != update {
		return usage("app_manifest_mismatch: update returned a different app id")
	}
	if update != "" && approval.Origin != origin {
		return usage("app_origin_mismatch: %s changed origin; reinstall to approve", name)
	}
	// A team installation replaces an identity install of the same app from
	// the same origin (recordInstalledApp), and is refused from another.
	if identity, err := loadIdentityInstall(home.Root, name); err != nil {
		return err
	} else if identity != nil && identity.Origin != origin {
		return refuse("app_installed_for_identity", "app_installed_for_identity: %s is installed for this identity from %s, not %s; nothing was registered", name, identity.Origin, origin)
	}

	if client == nil {
		if err := refuseTeamlessInstall(home, source); err != nil {
			return err
		}
		client, signed, err = signedTeamClient(cmd.Context(), home, selectedTeam(cmd), nil)
		if err != nil {
			return err
		}
	}
	previous, err := loadPluginProvenanceAt(home.Root, name)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	installedAt := now
	if previous != nil && strings.TrimSpace(previous.InstalledAt) != "" {
		installedAt = previous.InstalledAt
	}
	provenance := pluginProvenance{
		AppName:         name,
		AppID:           strings.TrimSpace(manifest.App.ID),
		ManifestVersion: strconv.Itoa(manifest.ManifestVersion),
		AppVersion:      strings.TrimSpace(manifest.App.Version),
		Origin:          strings.TrimSpace(manifest.App.Origin),
		Source:          source,
		ManifestURL:     app.variant.URL,
		Digest:          app.variant.Digest,
		InstalledAt:     installedAt,
		UpdatedAt:       now,
	}
	registered, err := registerAppInstallation(cmd.Context(), client, home.Root, signed.Service, app, previous, &provenance, update != "", selectedScopes, approval.InstallationID)
	if err != nil {
		return err
	}

	// An install posts one subscription per declared event; an update posts
	// none (registerAppInstallation).
	subscriptions := len(manifest.Events)
	if update != "" {
		subscriptions = 0
	}
	if err := recordInstalledApp(home, signed, name, origin, app.variant.Bytes, &provenance, registered, subscriptions); err != nil {
		return err
	}

	out := &pluginInstallOutput{
		Name: name, Path: manifestPluginDir(home.Root, name), Provenance: &provenance,
		Approved: true, IdentityHome: home.Root, ExistingGrantsUnchanged: true,
		GrantRefreshCommand: grantRefreshCommand(home.Root, provenance.RegisteredTeam),
	}
	countActiveGrants(cmd.Context(), client, out)
	return printOutput(cmd, out, formatPluginInstall)
}

// installableApp is an app's manifest as its origin serves it now.
type installableApp struct {
	variant      *appmanifest.Variant
	resolved     *appmanifest.Resolved
	name, origin string
}

// fetchInstallableApp reads the manifest at source, which must be the app's
// own origin.
func fetchInstallableApp(cmd *cobra.Command, source string) (*installableApp, error) {
	base, err := manifestBaseForSource(source)
	if err != nil {
		return nil, err
	}
	variant, err := discoverManifest(cmd.Context(), base, true)
	if err != nil {
		return nil, manifestError(err)
	}
	resolved, err := appmanifest.Load(variant.Bytes, reservedRootCommandNames(cmd.Root()))
	if err != nil {
		return nil, manifestError(err)
	}
	claimed := resolved.Manifest.App.Origin
	claimedBase, err := manifestBaseForSource(claimed)
	if err != nil {
		return nil, err
	}
	if claimedBase != base {
		return nil, refuse("origin_verification_required", "origin_verification_required: manifest fetched from %s claims origin %s (expected base %s); install from the app's served origin", variant.URL, claimed, claimedBase)
	}
	name := strings.TrimSpace(resolved.Manifest.App.ID)
	if err := validAppName(name); err != nil {
		return nil, err
	}
	origin, err := grantapps.CanonicalOrigin(claimed)
	if err != nil {
		return nil, err
	}
	return &installableApp{variant: variant, resolved: resolved, name: name, origin: origin}, nil
}

// recordInstalledApp approves the registered installation for the resident and
// stores its manifest. The resident approves the app only once its
// registration succeeded, so a refused install leaves the earlier approval in
// force; and only while the home is still the resident that registered it: a
// home whose identity, key or binding changed meanwhile gets nothing, and the
// refusal says what the server holds: an installation this command registered,
// or one already current that it did not change, and the event subscriptions
// it posted, if the manifest declared any.
func recordInstalledApp(home standinghome.Home, signed standinghome.SignedService, name, origin string, manifestBytes []byte, provenance *pluginProvenance, registered bool, subscriptions int) error {
	installation := fmt.Sprintf("installation %s of %s for team %s (generation %d)", provenance.RegisteredInstallationID, name, provenance.RegisteredTeam, provenance.RegisteredGeneration)
	var held string
	switch {
	case registered && subscriptions > 0:
		held = fmt.Sprintf("this command registered %s and its %d event subscriptions on the server", installation, subscriptions)
	case registered:
		held = fmt.Sprintf("this command registered %s on the server", installation)
	case subscriptions > 0:
		held = fmt.Sprintf("%s was already current on the server, and this command posted only its %d event subscriptions there", installation, subscriptions)
	default:
		held = installation + " was already current on the server, and this command wrote nothing there"
	}
	return withHomeLock(home, func() error {
		if err := requireSelectedResident(home, signed, fmt.Sprintf("%s; this home was not changed; run aweb plugin install %s from the resident's home to approve it", held, origin)); err != nil {
			return err
		}
		if err := changeAppApproval(home.Root, name, origin, provenance.RegisteredTeam, provenance.RegisteredInstallationID); err != nil {
			return err
		}
		if err := saveInstalledManifest(home.Root, name, manifestBytes, provenance); err != nil {
			return err
		}
		// The team installation replaces an identity install of the app. Until
		// the record is gone its digest no longer matches the stored
		// manifest, so dispatch refuses rather than trusting either.
		if err := os.Remove(identityInstallPath(home.Root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// refuseTeamlessInstall refuses a plain install from a home that belongs to
// no team, naming the identity install, before any request.
func refuseTeamlessInstall(home standinghome.Home, source string) error {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if state == nil || len(state.Memberships) == 0 {
		return refuse("team_required", "team_required: this home belongs to no team, so it cannot install an app for one; to install the app's identity tools for this identity alone, run aweb plugin install %s --identity", source)
	}
	return nil
}

// saveInstalledManifest writes the app's manifest and provenance into the
// home's store, in aw's order: the manifest, then its provenance. The caller
// holds the home's lock.
func saveInstalledManifest(home, name string, manifestBytes []byte, provenance *pluginProvenance) error {
	manifestPath := manifestPluginManifestPath(home, name)
	provenancePath := manifestPluginProvenancePath(home, name)
	for _, path := range []string{manifestPath, provenancePath} {
		if err := pathpreflight.PreflightFile(path, "app store", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(manifestPluginDir(home, name), 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(manifestPath, manifestBytes, 0o600); err != nil {
		return err
	}
	data, err := json.MarshalIndent(provenance, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(provenancePath, append(data, '\n'), 0o600)
}

func loadPluginProvenanceAt(home, name string) (*pluginProvenance, error) {
	path := manifestPluginProvenancePath(home, name)
	if err := pathpreflight.PreflightFile(path, "app store", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	data, err := readFileBounded(path, maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var provenance pluginProvenance
	if err := json.Unmarshal(data, &provenance); err != nil {
		return nil, fmt.Errorf("load app provenance %s: %w", path, err)
	}
	return &provenance, nil
}

// manifestBaseForSource is aw's (cli/go/cmd/aw/plugin.go:788-803).
func manifestBaseForSource(source string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(source))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", usage("invalid manifest source %q", source)
	}
	path := strings.TrimRight(u.Path, "/")
	for _, wellKnown := range []string{appmanifest.LegacyManifestPath, appmanifest.DiscoveryCatalogPath} {
		path = strings.TrimSuffix(path, wellKnown)
	}
	u.Path = strings.TrimRight(path, "/")
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// discoverManifest is aw's (cli/go/cmd/aw/plugin.go:807-814): the catalog and
// its variants are fetched without redirects; the legacy manifest keeps its
// same-origin redirect tolerance, unless legacyRedirects is false, as for an
// identity install, which follows no redirect.
func discoverManifest(ctx context.Context, base string, legacyRedirects bool) (*appmanifest.Variant, error) {
	return appmanifest.SelectVariant(base, appmanifest.SupportedManifestVersions, manifestFetch(ctx, base, legacyRedirects))
}

// manifestFetch reads discovery's paths under base.
func manifestFetch(ctx context.Context, base string, legacyRedirects bool) appmanifest.Fetch {
	return func(path string, maxBytes int64) (int, []byte, error) {
		return fetchManifestURL(ctx, base+path, min(maxBytes, maxManifestBytes), legacyRedirects && path == appmanifest.LegacyManifestPath)
	}
}

// fetchManifestURL is aw's (cli/go/cmd/aw/plugin.go:816-847).
func fetchManifestURL(ctx context.Context, rawURL string, maxBytes int64, sameOriginRedirects bool) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !sameOriginRedirects {
				return http.ErrUseLastResponse
			}
			origin := via[0].URL
			if req.URL.Scheme != origin.Scheme || req.URL.Host != origin.Host {
				return fmt.Errorf("manifest fetch cross-origin redirect from %s://%s to %s://%s", origin.Scheme, origin.Host, req.URL.Scheme, req.URL.Host)
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := readAllBounded(resp.Body, maxBytes)
	if err != nil {
		return 0, nil, fmt.Errorf("fetch manifest: %w", err)
	}
	return resp.StatusCode, data, nil
}

// manifestError is aw's (cli/go/cmd/aw/plugin.go:849-854), as a typed
// refusal under the manifest error's stable code.
func manifestError(err error) error {
	if code := appmanifest.ErrorCode(err); code != "" {
		return refuse(code, "%s: %v", code, err)
	}
	return err
}

// reservedRootCommandNames is aw's (cli/go/cmd/aw/plugin.go:1717-1736) over
// aweb's own root: an app may not take a built-in command's name or alias.
func reservedRootCommandNames(root *cobra.Command) map[string]bool {
	reserved := map[string]bool{"help": true, "completion": true}
	for _, cmd := range root.Commands() {
		if n := strings.TrimSpace(cmd.Name()); n != "" {
			reserved[n] = true
		}
		for _, alias := range cmd.Aliases {
			if alias = strings.TrimSpace(alias); alias != "" {
				reserved[alias] = true
			}
		}
	}
	return reserved
}

// registerAppInstallation is aw's registerManifestEvents
// (cli/go/cmd/aw/app_events.go:20-75) on the home's standing team client.
// It reads the team's current installation, confirms the fetched digest and
// the chosen scopes with the expected generation, and on a first install
// creates the default event subscriptions. The server fetches its own bytes
// from the declared origin and decides install-admin authority on this write.
//
// registered reports whether it sent the server a registration; a reused
// current installation is not one.
func registerAppInstallation(ctx context.Context, client *aweb.Client, home string, service standinghome.Service, app *installableApp, previous, next *pluginProvenance, update bool, selectedScopes []string, approvedInstallationID string) (registered bool, err error) {
	manifest := app.resolved.Manifest
	current, expected, err := readTeamInstallation(ctx, client, service.Team, app.name)
	if err != nil {
		return false, err
	}
	if update && (approvedInstallationID == "" || current.InstallationID != approvedInstallationID || current.State == "uninstalled") {
		return false, installationApprovalError("app_installation_changed", manifest.App.Origin, home, service.Team)
	}
	grantedScopes, err := installationScopes(app.resolved.InstallScopes, current.GrantedScopes, expected != nil, selectedScopes)
	if err != nil {
		return false, err
	}
	reuse := app.isInstalled(current) &&
		(selectedScopes == nil || (update && previous != nil && slices.Equal(current.GrantedScopes, grantedScopes) && previous.RegisteredTeam == service.Team && previous.RegisteredServer == service.Base))
	installed := current
	if !reuse {
		if err := keepsConnections(ctx, client, service.Team, app.name, app, current); err != nil {
			return false, err
		}
		installed, err = confirmTeamInstallation(ctx, client, service.Team, app, grantedScopes, expected)
		if err != nil {
			return false, err
		}
	}
	// Updates replace declarations and keys, but never reset the subscriber's
	// chosen intent. Only an explicit install creates the default subscriptions.
	if !update {
		for _, event := range manifest.Events {
			eventType := strings.TrimPrefix(strings.TrimSpace(event.Type), manifest.App.ID+"/")
			if err := client.Post(ctx, "/v1/events/subscriptions", map[string]any{
				"type":            manifest.App.ID + "/" + eventType,
				"delivery_intent": event.DefaultDeliveryIntent,
			}, nil); err != nil {
				return false, fmt.Errorf("subscribe to %s/%s (registration retained; retry install): %w", manifest.App.ID, eventType, err)
			}
		}
	}
	next.RegisteredDigest, next.RegisteredTeam, next.RegisteredServer = app.variant.Digest, service.Team, service.Base
	next.RegisteredInstallationID, next.RegisteredGeneration = installed.InstallationID, installed.Generation
	return !reuse, nil
}

// readTeamInstallation is team's record of an app, with the generation that a
// change of it must name: nil when the team has none.
func readTeamInstallation(ctx context.Context, client *aweb.Client, team, appID string) (current grantapps.Installation, expected *int64, err error) {
	err = client.Get(ctx, "/v1/apps/"+url.PathEscape(appID)+"/installation?team_id="+url.QueryEscape(team), &current)
	var apiErr *awid.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
		return grantapps.Installation{}, nil, nil
	case err != nil:
		return current, nil, fmt.Errorf("read current app installation: %w", err)
	case current.InstallationID == "" || current.Generation <= 0:
		return current, nil, refuse("installation_identity_required", "installation_identity_required: the team server returned no installation identity")
	}
	return current, &current.Generation, nil
}

// isInstalled reports whether installation is an active one of exactly app's
// bytes.
func (app *installableApp) isInstalled(installation grantapps.Installation) bool {
	return installation.State == "active" && installation.OriginVerified && installation.Digest == app.variant.Digest
}

// connects is how many connections with other apps app's manifest declares.
func (app *installableApp) connects() int {
	if app.resolved.Hooks == nil {
		return 0
	}
	return len(app.resolved.Hooks.Registrations) + len(app.resolved.Hooks.Productions)
}

// appConnections is how the hook bindings of a team's installation stand: what
// it receives from other apps and sends to them, such as the record of its use.
type appConnections int

const (
	connectionsNone appConnections = iota
	connectionsOn
	// connectionsStarting are active, and in force in a moment.
	connectionsStarting
	connectionsOff
	connectionsUnread
)

// readConnections reads them for current. One that is active is in force only
// from its active_from, a minute after its activation.
func readConnections(ctx context.Context, client *aweb.Client, team, appID string, current grantapps.Installation) appConnections {
	bindings, err := installationBindings(ctx, client, team, appID, current)
	if err != nil {
		return connectionsUnread
	}
	return connectionsOf(bindings)
}

// installationBindings are the hook bindings of current, in the generation
// that it is in.
func installationBindings(ctx context.Context, client *aweb.Client, team, appID string, current grantapps.Installation) ([]hookBinding, error) {
	listed, err := listHookBindings(ctx, client, team, appID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(listed.Bindings, func(binding hookBinding) bool {
		return binding.InstallationID != current.InstallationID || binding.Generation != current.Generation
	}), nil
}

// connectionsOf is how bindings stand together: as the one that stands worst.
func connectionsOf(bindings []hookBinding) appConnections {
	stand := connectionsNone
	for _, binding := range bindings {
		from, err := time.Parse(time.RFC3339, binding.ActiveFrom)
		one := connectionsOn
		switch {
		case binding.State != "active" || err != nil:
			one = connectionsOff
		case time.Now().Before(from):
			one = connectionsStarting
		}
		stand = max(stand, one)
	}
	return stand
}

// keepsConnections refuses to put app in the place of current where one of the
// two has connections: a new version ends those that are on, and nothing here
// turns the new ones on in the same yes. It is asked before the person is.
func keepsConnections(ctx context.Context, client *aweb.Client, team, name string, app *installableApp, current grantapps.Installation) error {
	if current.InstallationID == "" || current.State == "uninstalled" {
		return nil
	}
	stand := readConnections(ctx, client, team, app.name, current)
	if stand == connectionsUnread {
		return connectionsNotRead(name, team)
	}
	if stand == connectionsNone && app.connects() == 0 {
		return nil
	}
	return updateWithheld(name, team, app, current)
}

func connectionsNotRead(name, team string) error {
	return refuse("app_connections_unread", "We couldn't check how %s works with other apps for %s. Nothing has changed. Try again in a moment.", name, teamInWords(team))
}

// updateWithheld is the refusal of an update that would leave connections off.
func updateWithheld(name, team string, app *installableApp, current grantapps.Installation) error {
	says := fmt.Sprintf("%[1]s can't be updated for %[2]s yet. An update could interrupt how %[1]s works with other apps. We left the setup of %[2]s unchanged.", name, teamInWords(team))
	if current.Digest != app.variant.Digest {
		says += fmt.Sprintf("\n\nThe service now offers a different version of %[1]s. Agents may be unable to use it until %[2]s can update. Don't remove %[1]s to update it: adding it again won't restore its connections.", name, teamInWords(team))
	}
	return refuse("app_update_ends_connections", "%s", says)
}

// confirmTeamInstallation makes app the team's installation, with
// grantedScopes.
func confirmTeamInstallation(ctx context.Context, client *aweb.Client, team string, app *installableApp, grantedScopes []string, expected *int64) (installed grantapps.Installation, err error) {
	body := map[string]any{
		"app_id": app.resolved.Manifest.App.ID, "origin": app.resolved.Manifest.App.Origin,
		"digest": app.variant.Digest, "granted_scopes": append([]string{}, grantedScopes...),
		"expected_generation": expected,
	}
	if err := client.Post(ctx, "/v1/apps/install?team_id="+url.QueryEscape(team), body, &installed); err != nil {
		return installed, installAdminRefusal(err, team, "register app installation")
	}
	if installed.InstallationID == "" || installed.Generation <= 0 || !app.isInstalled(installed) {
		return installed, refuse("installation_identity_required", "installation_identity_required: the team server returned an invalid confirmation")
	}
	return installed, nil
}

// installationScopes is aw's (cli/go/cmd/aw/app_events.go:111-131).
func installationScopes(requested, current []string, existing bool, selected []string) ([]string, error) {
	chosen := selected
	if chosen == nil {
		chosen = requested
		if existing {
			chosen = nil
			for _, scope := range current {
				if slices.Contains(requested, scope) {
					chosen = append(chosen, scope)
				}
			}
		}
	}
	result := []string{}
	for _, scope := range chosen {
		scope = strings.TrimSpace(scope)
		if !slices.Contains(requested, scope) {
			return nil, refuse("scope_not_requested", "scope_not_requested: %s is not requested by the manifest", scope)
		}
		if !slices.Contains(result, scope) {
			result = append(result, scope)
		}
	}
	slices.Sort(result)
	return result, nil
}

// countActiveGrants is aw's addPluginGrantGuidance
// (cli/go/cmd/aw/plugin.go:361-401): existing grants keep their snapshots, so
// the answer says how many there are. A failed count is reported, not fatal.
func countActiveGrants(ctx context.Context, client *aweb.Client, out *pluginInstallOutput) {
	out.GrantCheckError = "unavailable"
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	grants, err := client.ListIdentityGrants(ctx)
	if err != nil {
		return
	}
	active := 0
	for _, grant := range grants.Grants {
		if grant.Status == "active" {
			active++
		}
	}
	out.ActiveGrants = &active
	out.GrantCheckError = ""
}

// grantRefreshCommand names the mint that gives a new grant this install's
// tools, in aweb's own spelling (aw's is cli/go/cmd/aw/plugin.go:765).
func grantRefreshCommand(home, team string) []string {
	return []string{"aweb", "--identity-home", home, "--team", team, "id", "grant", "mint", "--scope", "<scopes>", "--ttl", "<ttl>", "--out", "<new-grant-home>"}
}

// formatPluginInstall is aw's (cli/go/cmd/aw/plugin.go:476-499).
func formatPluginInstall(v any) string {
	out := v.(*pluginInstallOutput)
	text := fmt.Sprintf("Installed app %s; approved for this resident and future grants.\n", out.Name)
	if out.ActiveGrants != nil && *out.ActiveGrants == 0 {
		return text
	}
	if out.ActiveGrants != nil {
		plural := ""
		if *out.ActiveGrants != 1 {
			plural = "s"
		}
		text += fmt.Sprintf("%d active grant%s found for this resident in the selected team. Existing grants do not gain tools from this install or update.\n", *out.ActiveGrants, plural)
	} else {
		text += "Could not check active grants. Existing grants keep their original tool snapshots.\n"
	}
	text += fmt.Sprintf("If the running session cannot use this app, the resident owner must mint a replacement:\n  %s\nChoose the intended scopes and replace <ttl> with the intended lifetime. Replace <new-grant-home> with a new empty directory, then relaunch the agent with the new grant seat.\n", shellCommand(out.GrantRefreshCommand...))
	return text
}
