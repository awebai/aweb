package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	aweb "github.com/awebai/aw/aweb"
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

// sendHeldPerson sends a person whose key their service holds to the service's
// page for the team's apps: nothing here can sign as them, and there they see
// what the app at add can do and say their one yes. add is "" for a removal.
func sendHeldPerson(cmd *cobra.Command, person *personSelection, add string) error {
	held, _, err := heldSignIn(cmd.Context(), person.ID, person.Domain, teamServiceResolver)
	if err != nil || held == nil {
		return err
	}
	defer held.Close()
	team := selectedTeam(cmd)
	if team == "" {
		return refuse("team_required", "Say for which team: add --team NAME:DOMAIN. Nothing was changed.")
	}
	page, err := held.HeldTeamAppsPage(cmd.Context(), team)
	if err != nil {
		return heldRefusal(err)
	}
	if page == "" {
		return refuse("held_key_unsupported", "You can't add or remove apps in this organization yet. Nothing was changed.")
	}
	does := "remove"
	if add != "" {
		does, page = "add", page+"?add="+url.QueryEscape(add)
	}
	return refuse("confirm_in_browser", "Nothing was changed yet: you %s apps in your browser, where you see what changes and say yes once. Open:\n  %s", does, page)
}

// offeredApp is what the team's service says of an app that it offers by name,
// in its own words, of the one version whose digest it names.
type offeredApp struct {
	AppID     string `json:"app_id"`
	Name      string `json:"name"`
	Origin    string `json:"origin"`
	Digest    string `json:"digest"`
	AgentsCan string `json:"agents_can"`
	AppSees   string `json:"app_sees"`
}

// offeredWait is how long the question waits for the service's words.
const offeredWait = 5 * time.Second

// offeredWords are the service's words for exactly app as it was fetched, nil
// when it has none: a service need not offer any app (docs/app-installation-api.md),
// and then the app's own words are shown.
func offeredWords(ctx context.Context, client *aweb.Client, app *installableApp) *offeredApp {
	ctx, cancel := context.WithTimeout(ctx, offeredWait)
	defer cancel()
	var answer struct {
		Apps []offeredApp `json:"apps"`
	}
	if err := client.Get(ctx, "/v1/apps/offered", &answer); err != nil {
		return nil
	}
	for _, offered := range answer.Apps {
		if offered.AppID == app.name && offered.Origin == app.origin && offered.Digest == app.variant.Digest && offered.AgentsCan != "" && offered.AppSees != "" {
			return &offered
		}
	}
	return nil
}

func installForTeam(cmd *cobra.Command, person *personSelection, source string, selectedScopes []string) error {
	again := []string{"install", source}
	if selectedScopes != nil {
		// "a, b" names b too.
		selectedScopes = slices.Clone(selectedScopes)
		for i := range selectedScopes {
			selectedScopes[i] = strings.TrimSpace(selectedScopes[i])
		}
		again = append(again, "--grant-scope", strings.Join(selectedScopes, ","))
	}
	if err := refuseAgentSession(cmd, again...); err != nil {
		return err
	}
	if err := sendHeldPerson(cmd, person, source); err != nil {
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
		if err := confirmInstall(person, team, app, offeredWords(cmd.Context(), m.Client, app), current, selectedScopes); err != nil {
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
// says of itself is a stranger's text, so it is told as that and cleaned. Where
// the team's service describes this version itself, its words stand in place of
// the app's; what the app asks for is shown all the same.
func confirmInstall(person *personSelection, team string, app *installableApp, offered *offeredApp, current grantapps.Installation, selectedScopes []string) error {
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
	fmt.Fprintf(&shown, "The app %s is run at %s.\n", app.name, app.origin)
	if offered != nil {
		fmt.Fprintf(&shown, "Your team's service says of it:\n  %s\n  %s\n", appWords(offered.AgentsCan), appWords(offered.AppSees))
	} else {
		shown.WriteString(ownWords(app, team))
	}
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

// ownWords are what app says that the agents of team can do with it.
func ownWords(app *installableApp, team string) string {
	var shown strings.Builder
	fmt.Fprintf(&shown, "With it the agents of %s can, in the app's own words:\n", team)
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
	return shown.String()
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
	again := []string{"uninstall", appID}
	if expected > 0 {
		again = append(again, "--expected-generation", strconv.FormatInt(expected, 10))
	}
	if err := refuseAgentSession(cmd, again...); err != nil {
		return err
	}
	if err := sendHeldPerson(cmd, person, ""); err != nil {
		return err
	}
	m, err := personMessaging(cmd.Context(), person, selectedTeam(cmd), "uninstall an app of a team")
	if err != nil {
		return err
	}
	defer m.Close()
	return uninstallTeamApp(cmd, m.Client, m.Service.Team, appID, expected)
}
