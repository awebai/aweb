package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// aw's plugin remove for a resident (cli/go/cmd/aw/plugin.go:62-68, 133-138,
// 255-288, 503-512): it withdraws this resident's approval of the app and
// keeps the team's installation and the installed manifest. What differs from
// aw:
//   - the catalog is the standing home's own (app_store.go), changed under
//     the home's lock;
//   - aw's other branches, which delete an executable plugin or a manifest
//     installed with no identity from the per-machine plugin directory, are
//     not carried, since neither kind of install is (docs/design/aweb-cli.md
//     section 2.4). An app this home neither approved nor installed is
//     refused, as aw refuses a plugin that is not installed.

type pluginRemoveOutput struct {
	ApprovalRemoved bool   `json:"approval_removed,omitempty"`
	NotApproved     bool   `json:"not_approved,omitempty"`
	Name            string `json:"name"`
	Path            string `json:"path"`
	// An identity install of the app was removed whole
	// (removeIdentityInstallLocked).
	IdentityInstallRemoved *identityInstall `json:"identity_install_removed,omitempty"`
	// A stale identity record beside a team installation was removed.
	StaleIdentityRecordRemoved bool `json:"stale_identity_record_removed,omitempty"`
}

func newPluginRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <app>",
		Short: "Remove this home's app approval; keep the team installation",
		Long: "Remove this home's approval of an app only. The team's server installation and the installed manifest are unchanged.\n" +
			"Use aweb plugin uninstall to remove the team's server installation.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPluginRemove(cmd, strings.TrimSpace(args[0]))
		},
	}
}

func runPluginRemove(cmd *cobra.Command, name string) error {
	if err := validAppName(name); err != nil {
		return err
	}
	home, err := residentHome(cmd)
	if err != nil {
		return err
	}
	out := pluginRemoveOutput{Name: name, Path: appApprovalsPath(home.Root)}
	err = withHomeLock(home, func() error {
		removed, stale, err := removeIdentityInstallLocked(home.Root, name)
		if err != nil {
			return err
		}
		if removed != nil {
			out.IdentityInstallRemoved, out.Path = removed, manifestPluginDir(home.Root, name)
			return nil
		}
		out.StaleIdentityRecordRemoved = stale
		catalog, err := loadAppApprovals(home.Root)
		if err != nil {
			return err
		}
		if _, approved := catalog.Apps[name]; approved {
			out.ApprovalRemoved = true
			return changeAppApproval(home.Root, name, "", "", "")
		}
		if _, err := os.Stat(manifestPluginManifestPath(home.Root, name)); err == nil {
			out.NotApproved = true
			return nil
		}
		return fmt.Errorf("plugin %q is not installed", name)
	})
	if err != nil {
		return err
	}
	return printOutput(cmd, out, formatPluginRemove)
}

// formatPluginRemove is aw's (cli/go/cmd/aw/plugin.go:503-512) for the two
// outcomes a resident's remove has there, and says first when an identity
// install was removed whole.
func formatPluginRemove(v any) string {
	out := v.(pluginRemoveOutput)
	if out.IdentityInstallRemoved != nil {
		return fmt.Sprintf("Removed %s, installed for this identity from %s.\n", out.Name, out.IdentityInstallRemoved.Origin)
	}
	if out.NotApproved {
		return fmt.Sprintf("App %s was not approved for this resident; nothing changed.\n", out.Name)
	}
	return fmt.Sprintf("Removed this resident’s approval for %s; shared installation retained. Existing grants are unchanged.\n", out.Name)
}
