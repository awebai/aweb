package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

// A person installs and uninstalls an app for one of their teams. The team's
// service decides whether they may, at each act. Nothing is stored on this
// machine: the team's agents read the team's installation.

type teamInstallOutput struct {
	TeamID           string   `json:"team_id"`
	AppID            string   `json:"app_id"`
	Origin           string   `json:"origin"`
	InstallationID   string   `json:"installation_id"`
	Generation       int64    `json:"generation"`
	GrantedScopes    []string `json:"granted_scopes"`
	AlreadyInstalled bool     `json:"already_installed,omitempty"`
}

// installingPerson is actingPerson, and in an agent's session with no agent
// selected also the one signed in on this machine: the command is theirs to
// run, and refuseAgentSession says so.
func installingPerson(cmd *cobra.Command) (*personSelection, error) {
	person, err := actingPerson(cmd)
	if person != nil || err != nil || agentRuntimeMarker() == "" {
		return person, err
	}
	if home, err := resolveHome(cmd); err != nil || !noHome(home) {
		return nil, nil
	}
	selection, err := personlocal.Selected()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return selectPerson(cmd, selection.ID, selection.Domain)
}

// refuseAgentSession refuses an agent that runs a person's command with their
// sign-in: who may install an app is a person's decision. Nothing is opened or
// asked before it. again is what the person runs instead.
func refuseAgentSession(cmd *cobra.Command, again ...string) error {
	marker := agentRuntimeMarker()
	if marker == "" {
		return nil
	}
	if team := selectedTeam(cmd); team != "" {
		again = append(again, "--team", team)
	}
	return refuse("person_required", "Nothing was changed: an agent cannot install or uninstall an app for a team as its person (%s is set). Your person runs this in a terminal of their own:\n  %s",
		marker, shellCommand(append([]string{"aweb", "plugin"}, again...)...))
}

// refuseHeldPerson refuses a person whose key their service holds: nothing
// here can sign as them, and the service has no way yet to ask them. In an
// agent's session a sign-in that cannot be opened is no refusal of its own:
// refuseAgentSession, which comes next, gives the command for the person.
func refuseHeldPerson(cmd *cobra.Command, person *personSelection) error {
	held, _, err := heldSignIn(cmd.Context(), person.ID, person.Domain, teamServiceResolver)
	if err != nil && agentRuntimeMarker() != "" {
		return nil
	}
	if err != nil || held == nil {
		return err
	}
	held.Close()
	return refuse("held_key_unsupported", "You can't add or remove apps in this organization yet. Nothing was changed.")
}

func installForTeam(cmd *cobra.Command, person *personSelection, source string, selectedScopes []string) error {
	if err := refuseHeldPerson(cmd, person); err != nil {
		return err
	}
	again := []string{"install", source}
	if selectedScopes != nil {
		again = append(again, "--grant-scope", strings.Join(selectedScopes, ","))
	}
	if err := refuseAgentSession(cmd, again...); err != nil {
		return err
	}
	app, err := fetchInstallableApp(cmd, source)
	if err != nil {
		return err
	}
	m, err := personMessaging(cmd.Context(), person, selectedTeam(cmd), "install an app for a team")
	if err != nil {
		return err
	}
	defer m.Close()
	team := m.Service.Team
	current, expected, err := readTeamInstallation(cmd.Context(), m.Client, team, app.name)
	if err != nil {
		return err
	}
	installed, already := current, selectedScopes == nil && app.isInstalled(current)
	if !already {
		if err := confirmInstall(person, team, app, current, selectedScopes); err != nil {
			return err
		}
		if installed, err = confirmTeamInstallation(cmd.Context(), m.Client, team, app, app.resolved.InstallScopes, expected); err != nil {
			return err
		}
	}
	out := teamInstallOutput{
		TeamID: team, AppID: app.name, Origin: app.origin, InstallationID: installed.InstallationID, Generation: installed.Generation,
		GrantedScopes: append([]string{}, installed.GrantedScopes...), AlreadyInstalled: already,
	}
	return printOutput(cmd, out, formatTeamInstall)
}

// shownAppTools is how many of an app's commands the question names, and
// shownAppWords how many characters of what each says of itself.
const (
	shownAppTools = 12
	shownAppWords = 160
)

// appWords is what an app says of itself, on one line, without the characters
// that nobody sees and that can turn the writing round (Unicode Cf).
func appWords(text string) string {
	return awid.SanitizeErrorText(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text))
}

// confirmInstall shows the person what app is and what it asks for, and has
// them say yes once, before anything is written. --grant-scope never leads to
// more than it names, and is a yes only where there is no terminal: a command
// that an agent hands to its person must not say yes for them. What the app
// says of itself is a stranger's text, so it is told as that and cleaned.
func confirmInstall(person *personSelection, team string, app *installableApp, current grantapps.Installation, selectedScopes []string) error {
	asks := app.resolved.InstallScopes
	if _, err := installationScopes(asks, nil, false, selectedScopes); err != nil {
		return err
	}
	unnamed := slices.DeleteFunc(slices.Clone(asks), func(scope string) bool { return slices.Contains(selectedScopes, scope) })
	if selectedScopes != nil && len(unnamed) > 0 {
		return refuse("scopes_not_named", "%s asks for more than you named: %s. Nothing was added. To see everything that it asks for and decide, run:\n  %s",
			app.name, strings.Join(unnamed, ", "), shellCommand("aweb", "plugin", "install", app.origin, "--team", team))
	}
	terminal := person.Terminal
	if terminal == nil {
		terminal = humanAtTerminal
	}
	alone := terminal() != nil
	if alone && selectedScopes != nil {
		return nil
	}
	question := "Add " + app.name + " to " + team
	if current.State == "active" {
		question = "Update " + app.name + " in " + team
	}
	var shown strings.Builder
	fmt.Fprintf(&shown, "The app %s is run at %s.\nWith it the agents of %s can, in the app's own words:\n", app.name, app.origin, team)
	tools := app.resolved.Manifest.Tools
	for i, tool := range tools {
		if i == shownAppTools {
			fmt.Fprintf(&shown, "  and %d more\n", len(tools)-i)
			break
		}
		line := "  " + appWords(tool.Name)
		if about := []rune(appWords(tool.Description)); len(about) > shownAppWords {
			line += ": " + string(about[:shownAppWords]) + "…"
		} else if len(about) > 0 {
			line += ": " + string(about)
		}
		shown.WriteString(line + "\n")
	}
	shown.WriteString("It receives what your agents send it, and which agent sent it.\n")
	if len(asks) > 0 {
		fmt.Fprintf(&shown, "Permissions it asks for: %s\n", strings.Join(asks, ", "))
	}
	if current.State == "active" {
		added := slices.DeleteFunc(slices.Clone(asks), func(scope string) bool { return slices.Contains(current.GrantedScopes, scope) })
		if len(added) > 0 {
			fmt.Fprintf(&shown, "New since now: %s\n", strings.Join(added, ", "))
		}
	}
	if alone {
		return refuse("confirmation_required", "%sNothing was changed: this needs your yes at a terminal. To say yes in a script to all that it asks for, add --grant-scope %s", shown.String(), shellCommand(strings.Join(asks, ",")))
	}
	confirm := person.Confirm
	if confirm == nil {
		confirm = confirmAtTerminal
	}
	yes, err := confirm(shown.String() + question + "? [y/N] ")
	if err != nil {
		return err
	}
	if !yes {
		return refuse("install_not_confirmed", "%s wasn't added. Nothing was changed.", app.name)
	}
	return nil
}

func formatTeamInstall(v any) string {
	out := v.(teamInstallOutput)
	now := "has the app " + out.AppID + " now"
	if out.AlreadyInstalled {
		now = "already has the app " + out.AppID
	}
	allowed := "It is allowed nothing in the team."
	if len(out.GrantedScopes) > 0 {
		allowed = "It is allowed: " + strings.Join(out.GrantedScopes, ", ") + "."
	}
	return fmt.Sprintf("%s %s, from %s. %s\nIts agents can use it at once, a permanent agent from its next start: aweb %s help shows what it does.\n",
		out.TeamID, now, out.Origin, allowed, out.AppID)
}

// installAdminRefusal says who can do what the team's service refused to this
// caller; any other error it leaves as doing's. The refusal keeps its code,
// status and detail for --json.
func installAdminRefusal(err error, team, doing string) error {
	if awid.DescribeError(err).Reason != "admin_required" {
		return fmt.Errorf("%s: %w", doing, err)
	}
	domain, _, parseErr := awid.ParseTeamID(team)
	if parseErr != nil {
		return errors.Join(err, parseErr)
	}
	return &plainRefusal{text: fmt.Sprintf("You may not install or uninstall apps for %s. Ask an administrator of %s.", team, domain), err: err}
}

// uninstallForTeam is uninstallTeamApp as person.
func uninstallForTeam(cmd *cobra.Command, person *personSelection, appID string, expected int64) error {
	if err := refuseHeldPerson(cmd, person); err != nil {
		return err
	}
	if err := refuseAgentSession(cmd, "uninstall", appID); err != nil {
		return err
	}
	m, err := personMessaging(cmd.Context(), person, selectedTeam(cmd), "uninstall an app of a team")
	if err != nil {
		return err
	}
	defer m.Close()
	return uninstallTeamApp(cmd, m.Client, m.Service.Team, appID, expected)
}
