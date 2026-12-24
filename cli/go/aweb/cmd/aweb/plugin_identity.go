package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// Installing an app for an identity with no team (aweb-aeiz item 4;
// docs/app-manifest.md, "Installing for an identity with no team"). An
// identity tool's request is the identity-only envelope, bound to the app's
// own origin and request target and carrying no team credential, so the worst
// a hostile manifest at the origin the person named can obtain is a signature
// valid only there. The install therefore trusts the manifest on first fetch:
// it opens no team client, registers nothing and writes nothing but the
// record and the manifest bytes in the home. Dispatch pins those bytes, and
// only an explicit, confirmed update replaces them.

// identityInstallFile sits beside the app's manifest.json in its store
// directory, where a team installation keeps provenance.json instead: one
// installation per app id per home.
const identityInstallFile = "identity-install.json"

// identityInstall is the record of an identity install. It has no approval,
// grant or team field. The manifest's exact bytes are manifest.json.
type identityInstall struct {
	AppID           string `json:"app_id"`
	Origin          string `json:"origin"`
	ManifestVersion int    `json:"manifest_version"`
	ManifestSHA256  string `json:"manifest_sha256"`
	CatalogSHA256   string `json:"catalog_sha256,omitempty"`
	InstalledAt     string `json:"installed_at"`
}

type identityInstallOutput struct {
	IdentityHome string          `json:"identity_home"`
	Name         string          `json:"name"`
	Path         string          `json:"path"`
	Status       string          `json:"status"`
	Install      identityInstall `json:"identity_install"`
}

func identityInstallPath(home, name string) string {
	return filepath.Join(manifestPluginDir(home, name), identityInstallFile)
}

func loadIdentityInstall(home, name string) (*identityInstall, error) {
	path := identityInstallPath(home, name)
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
	var record identityInstall
	if err := appmanifest.DecodeSingleJSONStrict(data, &record); err != nil {
		return nil, fmt.Errorf("load identity install %s: %w", path, err)
	}
	return &record, nil
}

// fetchedIdentityApp is an app's manifest as an identity install accepts it.
type fetchedIdentityApp struct {
	name    string
	variant *appmanifest.Variant
	record  identityInstall
}

// identityAppOrigin is the origin an identity install fetches from: https, or
// http on a loopback host, with no path, as a canonical team server URL is
// (awid.CanonicalTeamServerURL).
func identityAppOrigin(source string) (string, error) {
	serverURL, audience, err := awid.CanonicalTeamServerURL(strings.TrimSpace(source))
	if err != nil || serverURL != audience {
		return "", refuse("identity_install_origin_invalid", "identity_install_origin_invalid: an identity install names the app's canonical origin, https (http only on a loopback host) with no path, credentials, query or fragment; got %q", source)
	}
	return audience, nil
}

// fetchIdentityApp discovers the app at origin as any install does (catalog
// first, the highest supported version, digest, version and app id checked;
// the legacy manifest only when there is no catalog), but follows no
// redirect, then validates it in full and requires an identity tool.
func fetchIdentityApp(cmd *cobra.Command, origin string) (*fetchedIdentityApp, error) {
	variant, err := discoverManifest(cmd.Context(), origin, false)
	if err != nil {
		return nil, manifestError(err)
	}
	resolved, err := appmanifest.Load(variant.Bytes, reservedRootCommandNames(cmd.Root()))
	if err != nil {
		return nil, manifestError(err)
	}
	manifest := resolved.Manifest
	claimed, err := canonicalAppOrigin(manifest.App.Origin)
	if err != nil || claimed != origin {
		return nil, refuse("origin_verification_required", "origin_verification_required: manifest fetched from %s claims origin %s; install from the app's served origin", variant.URL, manifest.App.Origin)
	}
	name := strings.TrimSpace(manifest.App.ID)
	if err := validAppName(name); err != nil {
		return nil, err
	}
	identityTools := 0
	for _, tool := range manifest.Tools {
		if strings.TrimSpace(tool.Auth) == "identity" {
			identityTools++
		}
	}
	if identityTools == 0 {
		return nil, refuse("identity_tools_required", "identity_tools_required: this app has no tools a teamless identity can use (%s, manifest version %d)", origin, manifest.ManifestVersion)
	}
	return &fetchedIdentityApp{name: name, variant: variant, record: identityInstall{
		AppID:           name,
		Origin:          origin,
		ManifestVersion: manifest.ManifestVersion,
		ManifestSHA256:  variant.Digest,
		CatalogSHA256:   variant.CatalogDigest,
	}}, nil
}

// saveIdentityInstall writes the record, then the manifest bytes. Dispatch
// uses an identity install only when the manifest's bytes hash to the
// record's digest, so an interrupted write is refused, never half-trusted. The
// caller holds the home's lock.
func saveIdentityInstall(home, name string, record identityInstall, manifestBytes []byte) error {
	recordPath, manifestPath := identityInstallPath(home, name), manifestPluginManifestPath(home, name)
	for _, path := range []string{recordPath, manifestPath} {
		if err := pathpreflight.PreflightFile(path, "app store", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(manifestPluginDir(home, name), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(recordPath, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return atomicfile.Write(manifestPath, manifestBytes, 0o600)
}

func refuseIdentityTeamFlag(cmd *cobra.Command) error {
	if selectedTeam(cmd) != "" {
		return usage("--team has no part in an identity install: it signs for no team")
	}
	return nil
}

// runIdentityInstall is `aweb plugin install <origin> --identity`.
func runIdentityInstall(cmd *cobra.Command, source string, selectedScopes []string) error {
	if selectedScopes != nil {
		return usage("--grant-scope has no part in an identity install: it grants nothing")
	}
	if err := refuseIdentityTeamFlag(cmd); err != nil {
		return err
	}
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	origin, err := identityAppOrigin(source)
	if err != nil {
		return err
	}
	app, err := fetchIdentityApp(cmd, origin)
	if err != nil {
		return err
	}
	app.record.InstalledAt = time.Now().UTC().Format(time.RFC3339)
	if err := withHomeLock(home, func() error {
		provenance, err := loadPluginProvenanceAt(home.Root, app.name)
		if err != nil {
			return err
		}
		if provenance != nil {
			return refuse("app_installed_for_team", "app_installed_for_team: %s is installed for team %s in this home, and its identity tools are already signed identity-only; nothing was changed", app.name, provenance.RegisteredTeam)
		}
		existing, err := loadIdentityInstall(home.Root, app.name)
		if err != nil {
			return err
		}
		if existing != nil {
			if _, err := os.Stat(manifestPluginManifestPath(home.Root, app.name)); err == nil {
				return refuse("app_already_installed", "app_already_installed: %s is already installed for this identity, from %s; run aweb plugin update %s --identity to fetch it again", app.name, existing.Origin, app.name)
			}
		}
		return saveIdentityInstall(home.Root, app.name, app.record, app.variant.Bytes)
	}); err != nil {
		return err
	}
	return printOutput(cmd, identityInstallOutput{IdentityHome: home.Root, Name: app.name, Path: manifestPluginDir(home.Root, app.name), Status: "installed", Install: app.record}, formatIdentityInstall)
}

func newPluginUpdateCommand() *cobra.Command {
	var identity bool
	var confirmDigest string
	cmd := &cobra.Command{
		Use:   "update <app> --identity",
		Short: "Fetch an identity-installed app's manifest again and, once confirmed, replace it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !identity {
				return usage("aweb plugin update fetches only an identity install again: pass --identity")
			}
			return runIdentityUpdate(cmd, strings.TrimSpace(args[0]), strings.TrimSpace(confirmDigest))
		},
	}
	cmd.Flags().BoolVar(&identity, "identity", false, "Update the app installed for this identity with no team")
	cmd.Flags().StringVar(&confirmDigest, "confirm-digest", "", "Replace the installed manifest with the fetched one of exactly this digest")
	return cmd
}

// runIdentityUpdate fetches the app again through the same discovery. A
// different manifest is shown as a change and replaces the record only when
// the person confirms its exact digest.
func runIdentityUpdate(cmd *cobra.Command, name, confirmDigest string) error {
	if err := refuseIdentityTeamFlag(cmd); err != nil {
		return err
	}
	if err := validAppName(name); err != nil {
		return err
	}
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	provenance, err := loadPluginProvenanceAt(home.Root, name)
	if err != nil {
		return err
	}
	if provenance != nil {
		return refuse("app_installed_for_team", "app_installed_for_team: %s is installed for team %s in this home; aweb plugin update --identity updates only an identity install, and nothing was changed", name, provenance.RegisteredTeam)
	}
	current, err := loadIdentityInstall(home.Root, name)
	if err != nil {
		return err
	}
	if current == nil {
		return refuse("identity_install_not_found", "identity_install_not_found: %s is not installed for this identity; install it with aweb plugin install <origin> --identity", name)
	}
	app, err := fetchIdentityApp(cmd, current.Origin)
	if err != nil {
		return err
	}
	if app.name != current.AppID {
		return refuse("app_id_changed", "app_id_changed: %s now serves app %q, not %q; nothing was replaced", current.Origin, app.name, current.AppID)
	}
	out := identityInstallOutput{IdentityHome: home.Root, Name: name, Path: manifestPluginDir(home.Root, name), Status: "unchanged", Install: *current}
	if app.record.ManifestSHA256 == current.ManifestSHA256 {
		return printOutput(cmd, out, formatIdentityInstall)
	}
	if confirmDigest != app.record.ManifestSHA256 {
		return refuse("app_manifest_changed", "app_manifest_changed: the manifest of %s at %s changed from %s (version %d) to %s (version %d); nothing was replaced. To use it, run aweb plugin update %s --identity --confirm-digest %s", name, current.Origin, current.ManifestSHA256, current.ManifestVersion, app.record.ManifestSHA256, app.record.ManifestVersion, name, app.record.ManifestSHA256)
	}
	app.record.InstalledAt = current.InstalledAt
	if err := withHomeLock(home, func() error {
		again, err := loadIdentityInstall(home.Root, name)
		if err != nil {
			return err
		}
		if team, err := loadPluginProvenanceAt(home.Root, name); err != nil {
			return err
		} else if team != nil {
			return refuse("app_installed_for_team", "app_installed_for_team: %s was installed for team %s while it was fetched; nothing was changed", name, team.RegisteredTeam)
		}
		if again == nil || *again != *current {
			return refuse("identity_install_changed", "identity_install_changed: the identity install of %s changed while it was fetched; run the command again", name)
		}
		return saveIdentityInstall(home.Root, name, app.record, app.variant.Bytes)
	}); err != nil {
		return err
	}
	out.Status, out.Install = "updated", app.record
	return printOutput(cmd, out, formatIdentityInstall)
}

func newPluginRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <app>",
		Short: "Remove an app installed for this identity with no team (its local record and manifest)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runIdentityRemove(cmd, strings.TrimSpace(args[0]))
		},
	}
}

// runIdentityRemove removes an identity install's manifest, then its
// record. A team installation is not removed by this client.
func runIdentityRemove(cmd *cobra.Command, name string) error {
	if err := validAppName(name); err != nil {
		return err
	}
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	var removed identityInstall
	status := "removed"
	if err := withHomeLock(home, func() error {
		record, err := loadIdentityInstall(home.Root, name)
		if err != nil {
			return err
		}
		provenance, err := loadPluginProvenanceAt(home.Root, name)
		if err != nil {
			return err
		}
		if provenance != nil {
			if record == nil {
				return refuse("app_installed_for_team", "app_installed_for_team: %s is installed for team %s; aweb plugin remove removes only an identity install here", name, provenance.RegisteredTeam)
			}
			// The team installation completed and governs (identityDispatchCheck):
			// only the identity record an interrupted replacement left is removed,
			// and the team's manifest and provenance are kept.
			removed, status = *record, "stale_identity_record_removed"
			if err := os.Remove(identityInstallPath(home.Root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		if record == nil {
			return refuse("identity_install_not_found", "identity_install_not_found: %s is not installed for this identity", name)
		}
		removed = *record
		for _, path := range []string{manifestPluginManifestPath(home.Root, name), identityInstallPath(home.Root, name)} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := os.Remove(manifestPluginDir(home.Root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove the store directory of %s: %w", name, err)
		}
		return nil
	}); err != nil {
		return err
	}
	return printOutput(cmd, identityInstallOutput{IdentityHome: home.Root, Name: name, Path: manifestPluginDir(home.Root, name), Status: status, Install: removed}, formatIdentityInstall)
}

// identityDispatchCheck is dispatch's reading of an identity install: the
// stored bytes must be the pinned ones, --team is refused, and only the
// manifest's identity and none tools run. A team installation's provenance
// is written last (recordInstalledApp), so where it exists the team
// installation completed and governs: an identity record left beside it by
// an interrupted replacement is ignored.
func identityDispatchCheck(home standinghome.Home, team, name string, manifestBytes []byte) (*identityInstall, error) {
	record, err := loadIdentityInstall(home.Root, name)
	if err != nil || record == nil {
		return nil, err
	}
	provenance, err := loadPluginProvenanceAt(home.Root, name)
	if err != nil {
		return nil, err
	}
	if provenance != nil {
		return nil, nil
	}
	if team != "" {
		return nil, usage("--team has no part in calling %s: it is installed for this identity with no team", name)
	}
	if appmanifest.ManifestDigest(manifestBytes) != record.ManifestSHA256 {
		return nil, refuse("identity_install_mismatch", "identity_install_mismatch: the stored manifest of %s is not the one its identity install pins (%s); run aweb plugin update %s --identity", name, record.ManifestSHA256, name)
	}
	return record, nil
}

func refuseTeamToolOfIdentityInstall(name string, tool *appmanifest.Tool) error {
	switch strings.TrimSpace(tool.Auth) {
	case "identity", "none":
		return nil
	}
	return refuse("team_installation_required", "team_installation_required: %s %s needs a team installation of %s; this home has it installed for its identity only", name, strings.TrimSpace(tool.Name), name)
}

func formatIdentityInstall(v any) string {
	out := v.(identityInstallOutput)
	return fmt.Sprintf("%s %s for this identity, from %s (manifest version %d, %s)\n", out.Name, out.Status, out.Install.Origin, out.Install.ManifestVersion, out.Install.ManifestSHA256)
}
