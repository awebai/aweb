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
	// name is the app as the person was shown it, and updated whether the team
	// had it before.
	name    string
	updated bool
	// Connections is how what it does with the team's other apps stands, and
	// Refused why the team's service would not turn that on.
	Connections string `json:"connections,omitempty"`
	Refused     string `json:"connections_refused,omitempty"`
	// connections is the worse of the app's own, own, and those of the app that
	// records it. canTurnOn is that the team's key is here, elsewhere that
	// somebody else keeps it.
	connections, own     appConnections
	recording            *recording
	canTurnOn, elsewhere bool
	ask                  string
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
// what adding the app at origin, or removing appID, would do, and decide.
func sendHeldPerson(cmd *cobra.Command, person *personSelection, origin, appID string) error {
	held, _, err := heldSignIn(cmd.Context(), person.ID, person.Domain, teamServiceResolver)
	if err != nil || held == nil {
		return err
	}
	defer held.Close()
	team := selectedTeam(cmd)
	if team == "" {
		return refuse("team_required", "Say for which team: add --team NAME:DOMAIN. Nothing has changed.")
	}
	page, err := held.HeldTeamAppsPage(cmd.Context(), team)
	if err != nil {
		return heldRefusal(err)
	}
	if page == "" {
		return refuse("held_key_unsupported", "You can't add or remove apps in this organization yet. Nothing has changed.")
	}
	if appID != "" {
		return refuse("review_in_browser", "Nothing has been removed. Open this link in your browser to see what removing %s from %s would do.\n  %s", appWords(appID), teamInWords(team), page+"/remove?app="+url.QueryEscape(appID))
	}
	return refuse("review_in_browser", "Nothing has changed. Open this link in your browser to review the app at %s for %s.\n  %s", appWords(origin), teamInWords(team), page+"?add="+url.QueryEscape(origin))
}

// teamInWords is teamID, name:domain, as a person reads it.
func teamInWords(teamID string) string {
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return teamID
	}
	return name + " at " + domain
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
	// RecordsIn is the offered app that records each use of this one, which
	// nobody can use while that doesn't record, and Recording what is recorded
	// there and who can read it.
	RecordsIn string `json:"records_in"`
	Recording string `json:"recording"`
}

// offeredLongest is the service's longest sentence and offeredNameLongest its
// longest name, in characters. A longer one could push the question off the
// screen, and then the app's own is shown.
const (
	offeredLongest     = 600
	offeredNameLongest = 64
)

func saysShortly(text string, longest int) bool {
	return text != "" && len([]rune(text)) <= longest
}

// offeredWait is how long the question waits for the service's words.
const offeredWait = 5 * time.Second

// offeredApps are the apps that the team's service offers by name: none when it
// doesn't say, for a service need not offer any (docs/app-installation-api.md).
func offeredApps(ctx context.Context, client *aweb.Client) []offeredApp {
	ctx, cancel := context.WithTimeout(ctx, offeredWait)
	defer cancel()
	var answer struct {
		Apps []offeredApp `json:"apps"`
	}
	if err := client.Get(ctx, "/v1/apps/offered", &answer); err != nil {
		return nil
	}
	return answer.Apps
}

// offeredWords are the service's words for exactly app as it was fetched, nil
// when it has none: then the app's own words are shown.
func offeredWords(offers []offeredApp, app *installableApp) *offeredApp {
	for _, offered := range offers {
		if offered.AppID == app.name && offered.Origin == app.origin && offered.Digest == app.variant.Digest && saysShortly(offered.AgentsCan, offeredLongest) && saysShortly(offered.AppSees, offeredLongest) {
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
	if err := sendHeldPerson(cmd, person, source, ""); err != nil {
		return err
	}
	app, err := fetchInstallableApp(cmd, source)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	s, err := openTeamSession(ctx, person, selectedTeam(cmd))
	if err != nil {
		return err
	}
	defer s.close()
	team := s.m.Service.Team
	current, expected, err := readTeamInstallation(ctx, s.m.Client, team, app.name)
	if err != nil {
		return err
	}
	offers := offeredApps(ctx, s.m.Client)
	offered := offeredWords(offers, app)
	name := shownName(app, offered)
	installed, already := current, selectedScopes == nil && app.isInstalled(current)
	out := teamInstallOutput{
		TeamID: team, AppID: app.name, Origin: app.origin, AlreadyInstalled: already, name: name, updated: current.State == "active",
	}
	turn, err := planConnections(ctx, s, person, app, name, current, already, offers, func(origin string) (*installableApp, error) { return fetchInstallableApp(cmd, origin) })
	if err != nil {
		return err
	}
	if turn != nil {
		out.recording, out.canTurnOn, out.elsewhere = turn.recording, turn.can(), turn.elsewhere
		out.ask = turn.ask
	}
	if already && turn != nil {
		if err := turn.confirmAgain(person, team, name, app.origin); err != nil {
			return err
		}
	}
	if !already {
		if err := confirmInstall(person, team, app, offered, current, selectedScopes, turn); err != nil {
			return err
		}
	}
	waits := turn != nil && turn.waits
	switch {
	case turn != nil && turn.hosted != nil:
		// The service installs and turns on, or neither.
		if err := s.open(ctx); err != nil {
			return err
		}
		if out.Refused, waits, err = turn.hosted.request(ctx, s.m.Client); err != nil {
			return err
		}
		if installed, _, err = readTeamInstallation(ctx, s.m.Client, team, app.name); err != nil {
			return err
		}
	case !already, turn != nil && turn.key != nil && turn.again:
		if err := s.open(ctx); err != nil {
			return err
		}
		if installed, err = confirmTeamInstallation(ctx, s.m.Client, team, app, app.resolved.InstallScopes, expected); err != nil {
			return err
		}
	}
	if turn != nil && turn.key != nil {
		out.Refused = turn.on(ctx, s, team, app, installed)
	}
	out.InstallationID, out.Generation = installed.InstallationID, installed.Generation
	out.GrantedScopes = append([]string{}, installed.GrantedScopes...)
	// The app is installed: what can't be read now is no error of that.
	out.own = connectionsUnread
	if err := s.open(ctx); err == nil {
		out.own = readConnections(ctx, s.m.Client, team, app.name, installed)
		out.recording.look(ctx, s.m.Client, team)
	}
	out.connections = out.own
	if out.recording != nil && out.recording.other != nil {
		out.connections = max(out.own, out.recording.stands)
	}
	if waits && out.connections == connectionsOff {
		out.connections = connectionsStarting
	}
	out.Connections = out.connections.word()
	return printOutput(cmd, out, formatTeamInstall)
}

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
func confirmInstall(person *personSelection, team string, app *installableApp, offered *offeredApp, current grantapps.Installation, selectedScopes []string, turn *connectionsTurn) error {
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
	// What an app does with others is never switched on without a person who
	// was asked.
	switches := turn.can()
	if alone && selectedScopes != nil && !switches {
		return nil
	}
	name, updates := shownName(app, offered), current.State == "active"
	// Whose app it is stands in the question itself: the name is the app's own
	// choice, and the first line may be off the screen by then.
	question, declined := fmt.Sprintf("Add %s (%s) to %s", name, app.origin, teamInWords(team)), "added"
	var added []string
	if updates {
		question, declined = fmt.Sprintf("Update %s (%s) on %s", name, app.origin, teamInWords(team)), "updated"
		added = slices.DeleteFunc(slices.Clone(asks), func(scope string) bool { return slices.Contains(current.GrantedScopes, scope) })
	}
	var shown strings.Builder
	fmt.Fprintf(&shown, "%s at %s\n", name, app.origin)
	if offered != nil {
		fmt.Fprintf(&shown, "Description from your team's service\n%s\n%s\n", appWords(offered.AgentsCan), appWords(offered.AppSees))
	} else {
		shown.WriteString(ownWords(app, added))
	}
	shown.WriteString("\n")
	if len(asks) > 0 {
		fmt.Fprintf(&shown, "Requested permissions: %s\n", strings.Join(asks, ", "))
	} else {
		shown.WriteString("No team permissions requested\n")
	}
	if len(added) > 0 {
		fmt.Fprintf(&shown, "New permissions in this update: %s\n", strings.Join(added, ", "))
	}
	if turn != nil {
		shown.WriteString(turn.says(team, name, updates))
	}
	if alone && switches {
		return refuse("confirmation_required", "%sNothing has changed: this needs your yes at a terminal.", shown.String())
	}
	if alone {
		return refuse("confirmation_required", "%sNothing has changed: this needs your yes at a terminal. To say yes in a script to all that it asks for, add --grant-scope %s", shown.String(), shellCommand(strings.Join(asks, ",")))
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
		return refuse("install_not_confirmed", "%s wasn't %s. Nothing has changed.", name, declined)
	}
	return nil
}

// shownName is the name that a person reads for app: the one its team's service
// offers this version by, else the one that the app gives itself.
func shownName(app *installableApp, offered *offeredApp) string {
	if offered != nil {
		if name := appWords(offered.Name); saysShortly(name, offeredNameLongest) {
			return name
		}
	}
	return app.name
}

// ownWords are what app says that agents can do with it: each command, whole,
// under the permission that it needs. Those with a permission of added stand
// last, where the person still sees them when they answer, and the first line
// names them. A permission that no command explains is said to be unexplained.
func ownWords(app *installableApp, added []string) string {
	isNew := func(scope string) bool { return slices.Contains(added, scope) }
	needed, commands, explained := []string{}, map[string][]string{}, map[string]bool{}
	for _, tool := range app.resolved.Manifest.Tools {
		if !slices.Contains(app.resolved.AgentTools, strings.TrimSpace(tool.Name)) {
			continue
		}
		scopes := slices.Sorted(slices.Values(tool.Scopes))
		needs, line := strings.Join(scopes, ", "), "  "+appWords(tool.Name)
		if about := appWords(tool.Description); about != "" {
			line += ": " + about
			for _, scope := range scopes {
				explained[scope] = true
			}
		}
		if _, known := commands[needs]; !known {
			needed = append(needed, needs)
		}
		commands[needs] = append(commands[needs], line)
	}
	var shown strings.Builder
	if len(added) > 0 {
		fmt.Fprintf(&shown, "This update asks for new permissions: %s. What they allow stands at the end.\n", strings.Join(added, ", "))
	}
	if len(needed) == 0 {
		shown.WriteString("This app lists no commands for your agents.\n")
	} else {
		shown.WriteString("Here's what the app says your agents can do.\n")
	}
	groups := func(heading string, news bool) {
		for _, needs := range needed {
			if slices.ContainsFunc(strings.Split(needs, ", "), isNew) != news {
				continue
			}
			under := heading + needs
			if needs == "" {
				under = "With no permission"
			}
			fmt.Fprintf(&shown, "\n%s\n%s\n", under, strings.Join(commands[needs], "\n"))
		}
		for _, scope := range app.resolved.InstallScopes {
			if !explained[scope] && isNew(scope) == news {
				fmt.Fprintf(&shown, "\nThe app doesn't explain what %s is for.\n", scope)
			}
		}
	}
	groups("With ", false)
	fmt.Fprintf(&shown, "\n%s receives what your agents send it, and which agent sent it.\n", app.name)
	groups("New in this update, with ", true)
	return shown.String()
}

func formatTeamInstall(v any) string {
	out := v.(teamInstallOutput)
	team := teamInWords(out.TeamID)
	granted := "No team permissions were granted."
	if len(out.GrantedScopes) > 0 {
		granted = "Permissions granted: " + strings.Join(out.GrantedScopes, ", ")
	}
	if out.connections == connectionsStarting || (out.connections == connectionsOff && (out.recording != nil || out.Refused != "")) {
		return out.connectionsReceipt(team, granted)
	}
	facts := "\n\nAddress: " + out.Origin + "\n" + granted + "\n"
	if out.connections == connectionsOff || out.connections == connectionsUnread {
		// Agents may not be able to use it, so nothing is said of using it next.
		result, stand := out.name+" was added to "+team, ", but some connections aren't active yet.\nFeatures that need those connections are unavailable."
		switch {
		case out.AlreadyInstalled:
			result, stand = team+" already has this version of "+out.name, ". Some connections aren't active yet.\nFeatures that need those connections are unavailable."
		case out.updated:
			result = out.name + " was updated for " + team
		}
		if out.connections == connectionsUnread {
			stand = ".\nWe couldn't check whether its connections are active."
		}
		return result + stand + facts
	}
	result := out.name + " is connected to " + team + ". Permanent agents get it the next time they start."
	switch {
	case out.AlreadyInstalled:
		result = out.name + " is connected to " + team + " already, in this version. Nothing has changed."
	case out.updated:
		result = out.name + " is updated on " + team + ". Permanent agents get the update the next time they start."
	}
	return result + facts + "\nRun aweb " + out.AppID + " help to see the commands.\n"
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
	if err := sendHeldPerson(cmd, person, "", appID); err != nil {
		return err
	}
	m, err := personMessaging(cmd.Context(), person, selectedTeam(cmd), "uninstall an app of a team")
	if err != nil {
		return err
	}
	defer m.Close()
	return uninstallTeamApp(cmd, m.Client, m.Service.Team, appID, expected)
}
