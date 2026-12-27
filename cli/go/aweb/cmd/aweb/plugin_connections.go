package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// An app that works together with the team's other apps, as one whose use
// another one records, does so through hook bindings. Each version of the app
// has its own, and they are off until the team's key signs them. A person who
// keeps that key on this computer installs or updates such an app and turns
// its bindings on with one yes.

const activateSetPath = "/v1/apps/hook-bindings/activate-set"

// teamSession is a person's session with their team's service. A founder's own
// key and the team's lie under one lock, so it is closed while the team's key
// is open, and while the person thinks.
type teamSession struct {
	person *personSelection
	team   string
	m      *messaging
}

func openTeamSession(ctx context.Context, person *personSelection, team string) (*teamSession, error) {
	s := &teamSession{person: person, team: team}
	if err := s.open(ctx); err != nil {
		return nil, err
	}
	s.team = s.m.Service.Team
	return s, nil
}

func (s *teamSession) open(ctx context.Context) error {
	if s.m != nil {
		return nil
	}
	m, err := personMessaging(ctx, s.person, s.team, "install an app for a team")
	if err != nil {
		return err
	}
	s.m = &m
	return nil
}

func (s *teamSession) close() {
	if s.m != nil {
		s.m.Close()
		s.m = nil
	}
}

// recording is what is known, from the apps that the team's service offers, of
// the record that an app keeps of others or that another one keeps of it.
type recording struct {
	recorder string
	stops    []string
	says     []string
	// other is the recorder where that isn't the app that is asked about: the
	// team may not have it, or have it with its own connections off, and then
	// nothing is recorded whatever this app does.
	other *offeredApp
	// missing is that the team doesn't have other, and stands how its
	// connections stand.
	missing bool
	stands  appConnections
}

// look reads how the other app that records stands in team.
func (r *recording) look(ctx context.Context, client *aweb.Client, team string) {
	if r == nil || r.other == nil {
		return
	}
	has, _, err := readTeamInstallation(ctx, client, team, r.other.AppID)
	r.missing, r.stands = false, connectionsUnread
	switch {
	case err != nil:
	case has.State != "active" || has.Origin != r.other.Origin:
		r.missing, r.stands = true, connectionsOff
	default:
		// One that receives nothing records nothing.
		if r.stands = readConnections(ctx, client, team, r.other.AppID, has); r.stands == connectionsNone {
			r.stands = connectionsOff
		}
	}
}

// first is what has to be done about the other app before this one can be used,
// with its command, empty when nothing has.
func (r *recording) first(team string) string {
	if r == nil || r.other == nil || r.stands < connectionsOff {
		return ""
	}
	if r.stands == connectionsUnread {
		return fmt.Sprintf("We couldn't check whether %s records in %s. While it doesn't, no agent in %s can use %s.\n", r.recorder, teamInWords(team), shortTeamName(team), r.stopped())
	}
	lacks, does := fmt.Sprintf("Recording in %s's %s is off", shortTeamName(team), r.recorder), "To turn it on, run"
	if r.missing {
		lacks, does = fmt.Sprintf("%s doesn't have %s, which records the use of %s", teamInWords(team), r.recorder, r.stopped()), "To add it, run"
	}
	return fmt.Sprintf("%s. Until that changes, no agent in %s can use %s. %s:\n  %s\n", lacks, shortTeamName(team), r.stopped(), does,
		shellCommand("aweb", "plugin", "install", r.other.Origin, "--team", team))
}

// recordingOf is app's recording, nil where the service names none.
func recordingOf(ctx context.Context, client *aweb.Client, team string, app *installableApp, offers []offeredApp) *recording {
	named := func(offer offeredApp) string {
		if name := appWords(offer.Name); saysShortly(name, offeredNameLongest) {
			return name
		}
		return offer.AppID
	}
	var ours, recorder *offeredApp
	for i := range offers {
		if offers[i].AppID == app.name && offers[i].Origin == app.origin {
			ours = &offers[i]
		}
	}
	if ours == nil {
		return nil
	}
	of := []offeredApp{}
	if ours.RecordsIn != "" {
		for i := range offers {
			if offers[i].AppID == ours.RecordsIn {
				recorder = &offers[i]
			}
		}
		of = append(of, *ours)
	} else {
		recorder = ours
		for _, offer := range offers {
			if offer.RecordsIn != ours.AppID {
				continue
			}
			if has, _, err := readTeamInstallation(ctx, client, team, offer.AppID); err == nil && has.State == "active" {
				of = append(of, offer)
			}
		}
	}
	if recorder == nil || len(of) == 0 {
		return nil
	}
	known := &recording{recorder: named(*recorder)}
	if recorder != ours {
		known.other = recorder
		known.look(ctx, client, team)
	}
	for _, offer := range of {
		known.stops = append(known.stops, named(offer))
		// The words were written for one version of the app that is asked about.
		if ours.Digest == app.variant.Digest && saysShortly(offer.Recording, offeredLongest) {
			known.says = append(known.says, appWords(offer.Recording))
		}
	}
	return known
}

func (r *recording) stopped() string { return strings.Join(r.stops, " or ") }

// connectionsTurn is what a yes to an app says of its connections, and with a
// key what it turns on.
type connectionsTurn struct {
	key       *ownTeamKey
	audience  string
	recording *recording
	// sends and receives are the hooks of the version that is asked about, with
	// what it reads for them and the permissions that it gets.
	sends, receives []string
	// elsewhere is that the team's key would turn them on, and isn't here.
	elsewhere bool
	// hosted is the plan where the service signs, for asked: the app, and the
	// one that records it. waits is that an earlier yes is on its way there, and
	// ask whom to ask where this person may not say it.
	hosted *recordingPlan
	asked  []*installableApp
	waits  bool
	ask    string
	// again is that the team has this version with a connection that somebody
	// switched off, which only installing it again brings back. That ends those
	// too that are on.
	again bool
	// wasOff is that an update brings back what somebody switched off.
	wasOff bool
}

// can reports whether a yes here turns the connections on.
func (t *connectionsTurn) can() bool { return t != nil && (t.key != nil || t.hosted != nil) }

// planConnections is the turn that goes with app in the place of current, nil
// when neither has connections. It refuses an update that would leave them off
// with nobody here who can turn them on again. Nothing is written, and the
// session is closed where the team's key was looked for.
func planConnections(ctx context.Context, s *teamSession, person *personSelection, app *installableApp, name string, current grantapps.Installation, already bool, offers []offeredApp, fetch func(string) (*installableApp, error)) (*connectionsTurn, error) {
	client, team := s.m.Client, s.m.Service.Team
	has := current.InstallationID != "" && current.State != "uninstalled"
	var bindings []hookBinding
	if has {
		var err error
		if bindings, err = installationBindings(ctx, client, team, app.name, current); err != nil {
			if already {
				return nil, nil // the receipt says that they can't be read
			}
			return nil, connectionsNotRead(name, team)
		}
	}
	again := already && slices.ContainsFunc(bindings, isSwitchedOff)
	switch {
	case already && !again && !slices.ContainsFunc(bindings, isPending):
		if len(bindings) == 0 {
			return nil, nil
		}
		turn := &connectionsTurn{recording: recordingOf(ctx, client, team, app, offers)}
		if turn.recording.first(team) != "" && turn.recording.stands == connectionsOff {
			return turn, turn.planHosted(ctx, client, team, name, app, false, true, fetch)
		}
		return turn, nil
	case !already && app.connects() == 0:
		if len(bindings) == 0 {
			return nil, nil
		}
		return nil, updateWithheld(name, team, app, current)
	}
	turn := &connectionsTurn{recording: recordingOf(ctx, client, team, app, offers), again: again, wasOff: !already && slices.ContainsFunc(bindings, isSwitchedOff)}
	for _, one := range app.resolved.Hooks.Registrations {
		turn.receives = append(turn.receives, one.Hook+" (permissions: "+namesOrNone(one.Scopes)+")")
	}
	for _, one := range app.resolved.Hooks.Productions {
		turn.sends = append(turn.sends, one.Hook+" (reads: "+namesOrNone(one.Reads)+")")
	}
	audience, err := ownerActAudience(s.m.Service.Base)
	if err == nil {
		takes, err := takesSets(ctx, client)
		if err != nil {
			return nil, connectionsNotRead(name, team)
		}
		if takes {
			s.close()
			if turn.key, err = findOwnTeamKey(ctx, person, team); err != nil {
				return nil, err
			}
			turn.audience = audience
			domain, _, _ := awid.ParseTeamID(team)
			turn.elsewhere = turn.key == nil && !isAwebHostedNamespace(domain)
		}
	}
	if turn.key != nil {
		return turn, nil
	}
	if err := s.open(ctx); err != nil {
		return nil, err
	}
	needed := has && !already
	if err := turn.planHosted(ctx, s.m.Client, team, name, app, needed, already, fetch); err != nil {
		return nil, err
	}
	if turn.waits && !already {
		return nil, refuse("recording_on_its_way", "An earlier yes for %s is still on its way. Nothing has changed. Run this again in a minute.", teamInWords(team))
	}
	if needed && turn.hosted == nil {
		return nil, updateWithheld(name, team, app, current)
	}
	return turn, nil
}

func namesOrNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(ownerActNames(names), ", ")
}

// isSwitchedOff is a connection that was ended for good in the installation that
// the team has.
func isSwitchedOff(binding hookBinding) bool {
	return binding.State != "pending" && binding.State != "active"
}

func isPending(binding hookBinding) bool { return binding.State == "pending" }

// takesSets reports whether the team's service has the route that turns
// connections on together. An empty body changes nothing at one that has.
func takesSets(ctx context.Context, client *aweb.Client) (bool, error) {
	err := client.Post(ctx, activateSetPath, map[string]string{}, nil)
	var answer *awid.APIError
	if !errors.As(err, &answer) {
		return false, errors.Join(err, errors.New("no refusal of an empty act"))
	}
	switch answer.StatusCode {
	case http.StatusUnprocessableEntity:
		return true, nil
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return false, nil
	}
	return false, err
}

// ownTeamKey is the key of a team that a founding on this computer keeps.
type ownTeamKey struct {
	source       teamControllerSource
	domain, name string
}

func (k *ownTeamKey) open(ctx context.Context) (teamController, func(), error) {
	controller, _, release, err := k.source(ctx, k.domain, k.name)
	return controller, release, err
}

// findOwnTeamKey is team's key when person is the founder in use here and their
// founding keeps it, nil when it doesn't. The key is read once and held against
// the team's registry, so that one that can't sign is known before the question.
func findOwnTeamKey(ctx context.Context, person *personSelection, team string) (*ownTeamKey, error) {
	domain, name, err := awid.ParseTeamID(team)
	if err != nil {
		return nil, err
	}
	selection, err := personlocal.Selected()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if selection.Kind != "founder" || selection.ID != strings.TrimSpace(person.ID) || awconfig.NormalizeDomain(selection.Domain) != domain {
		return nil, nil
	}
	key := &ownTeamKey{source: founderTeamController(selection.Home, teamServiceResolver), domain: domain, name: name}
	_, release, err := key.open(ctx)
	var refused *orgcreate.Error
	if errors.As(err, &refused) && refused.Code == "founder_team_mismatch" {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the key of %s on this computer can't be used now, so nothing has changed: %w", teamInWords(team), err)
	}
	release()
	return key, nil
}

// says is what stands before the question: what the yes turns on, and last what
// stops meanwhile.
func (t *connectionsTurn) says(team, name string, updates bool) string {
	var b strings.Builder
	b.WriteString("\n")
	if !t.can() {
		if t.ask != "" {
			fmt.Fprintf(&b, "%s works together with other apps. That stays off for now. %s to turn it on.\n", name, t.ask)
		} else if t.elsewhere {
			fmt.Fprintf(&b, "%s works together with other apps. That stays off until whoever keeps the key of %s turns it on.\n", name, teamInWords(team))
		} else {
			fmt.Fprintf(&b, "%s works together with other apps. That can't be turned on from here yet, so it stays off.\n", name)
		}
		return b.String()
	}
	b.WriteString(t.turnsOn(team, name))
	if t.hosted == nil {
		b.WriteString(t.recording.first(team))
	}
	if t.wasOff {
		fmt.Fprintf(&b, "A connection of %s was switched off. This turns it on again.\n", name)
	}
	if updates {
		b.WriteString(t.pause(team, name))
	}
	return b.String()
}

// pause is what stops meanwhile: nothing where nothing is recorded now.
func (t *connectionsTurn) pause(team, name string) string {
	switch {
	case t.recording.first(team) != "":
		return ""
	case t.recording != nil:
		return fmt.Sprintf("Recording in %s's %s will pause for about a minute or two. During that time, no agent in %s can use %s.\n", shortTeamName(team), t.recording.recorder, shortTeamName(team), t.recording.stopped())
	}
	return fmt.Sprintf("%s's connections with other apps will pause for about a minute or two. During that time, features that need them are unavailable.\n", name)
}

// turnsOn is what the yes turns on, in the service's words where it has them
// for this version, and always by the names that the app's manifest has for it.
func (t *connectionsTurn) turnsOn(team, name string) string {
	var b strings.Builder
	beside, lines := "", ""
	if t.hosted != nil {
		beside, lines = t.hostedLines(name)
	}
	b.WriteString(beside)
	if t.recording != nil && len(t.recording.says) > 0 {
		b.WriteString(strings.Join(t.recording.says, "\n") + "\n")
	} else {
		if len(t.receives) > 0 {
			fmt.Fprintf(&b, "%s will get a record of what agents in %s do with its other apps.\n", name, shortTeamName(team))
		}
		if len(t.sends) > 0 {
			fmt.Fprintf(&b, "%s will send a record of what agents do with it to the team's apps that keep such records.\n", name)
		}
	}
	b.WriteString("Your yes turns this on:\n")
	if t.hosted != nil {
		return b.String() + lines
	}
	for _, hook := range t.receives {
		fmt.Fprintf(&b, "  %s receives %s\n", name, hook)
	}
	for _, hook := range t.sends {
		fmt.Fprintf(&b, "  %s sends %s\n", name, hook)
	}
	return b.String()
}

// confirmAgain asks for the missing part alone, where the team has this version
// and its connections are not on.
func (t *connectionsTurn) confirmAgain(person *personSelection, team, name, origin string) error {
	if !t.can() {
		return nil
	}
	what := fmt.Sprintf("the connections of %s (%s)", name, origin)
	stands := "Some connections aren't active. Features that need those connections are unavailable."
	if t.recording != nil {
		what, stands = "recording back", t.off(team)
	}
	first := ""
	if t.hosted == nil {
		first = t.recording.first(team)
	}
	if t.again {
		first += fmt.Sprintf("A connection of %s was switched off. Your yes installs this version again, which turns all of them on.\n%s", name, t.pause(team, name))
	}
	shown := fmt.Sprintf("%s already has this version of %s. %s\n\n%s%s", teamInWords(team), name, stands, t.turnsOn(team, name), first)
	terminal := person.Terminal
	if terminal == nil {
		terminal = humanAtTerminal
	}
	if terminal() != nil {
		return refuse("confirmation_required", "%sNothing has changed: this needs your yes at a terminal.", shown)
	}
	confirm := person.Confirm
	if confirm == nil {
		confirm = confirmAtTerminal
	}
	yes, err := confirm(shown + "Turn " + what + " on for " + teamInWords(team) + "? [y/N] ")
	if err != nil {
		return err
	}
	if !yes {
		return refuse("connections_not_confirmed", "Nothing has changed. %s", stands)
	}
	return nil
}

func (t *connectionsTurn) off(team string) string { return recordingOff(t.recording, team) }

func recordingOff(r *recording, team string) string {
	return fmt.Sprintf("Recording is off. No agent in %s can use %s.", shortTeamName(team), r.stopped())
}

// on turns on what installed has pending: each binding is held against the
// manifest that the person was shown, and one act names them all. The app is
// installed by now, so what stops it is answered as refused, never as an error
// that would sound as if nothing had happened. An answer that is lost is none:
// the caller reads how the connections stand.
func (t *connectionsTurn) on(ctx context.Context, s *teamSession, team string, app *installableApp, installed grantapps.Installation) (refused string) {
	set, err := t.pendingSet(ctx, s, team, app, installed)
	if err != nil || set == nil {
		return refusedText(err)
	}
	s.close()
	body, err := t.sign(ctx, team, set)
	if err != nil {
		return refusedText(err)
	}
	if err := s.open(ctx); err != nil {
		return refusedText(err)
	}
	post, cancel := context.WithTimeout(ctx, awid.APITimeout())
	defer cancel()
	err = s.m.Client.Post(post, activateSetPath, body, nil)
	var answer *awid.APIError
	if errors.As(err, &answer) && answer.StatusCode >= 400 && answer.StatusCode < 500 {
		return refusedText(err)
	}
	return ""
}

func refusedText(err error) string {
	if err == nil {
		return ""
	}
	return awid.SanitizeErrorText(err.Error())
}

// pendingSet is the subject of the act, nil when nothing is pending.
func (t *connectionsTurn) pendingSet(ctx context.Context, s *teamSession, team string, app *installableApp, installed grantapps.Installation) (map[string]any, error) {
	if err := s.open(ctx); err != nil {
		return nil, err
	}
	bindings, err := installationBindings(ctx, s.m.Client, team, app.name, installed)
	if err != nil {
		return nil, err
	}
	if len(bindings) != app.connects() {
		return nil, fmt.Errorf("the service lists %d connections, and the app declares %d", len(bindings), app.connects())
	}
	pending := slices.DeleteFunc(bindings, func(binding hookBinding) bool { return !isPending(binding) })
	if len(pending) == 0 {
		return nil, nil
	}
	slices.SortFunc(pending, func(a, b hookBinding) int { return strings.Compare(a.BindingID, b.BindingID) })
	subjects := make([]map[string]any, 0, len(pending))
	for _, binding := range pending {
		if binding.Digest != app.variant.Digest {
			return nil, fmt.Errorf("the service names version %s of the app, and you were shown %s", binding.Digest, app.variant.Digest)
		}
		subject, err := hookBindingSubject(binding, app.resolved)
		if err != nil {
			return nil, err
		}
		subjects = append(subjects, subject)
	}
	return awid.HookBindingSetSubject(subjects)
}

func (t *connectionsTurn) sign(ctx context.Context, team string, set map[string]any) (map[string]string, error) {
	controller, release, err := t.key.open(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	act, err := newOwnerAct("hook-binding.activate-set", team, t.audience, controller.key, set, time.Now())
	if err != nil {
		return nil, err
	}
	signing, signature, err := awid.SignOwnerAct(controller.key, act)
	if err != nil {
		return nil, err
	}
	return map[string]string{"act": base64.StdEncoding.EncodeToString(signing), "signature": signature}, nil
}

// shortTeamName is the name of teamID without its organization.
func shortTeamName(teamID string) string {
	_, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return teamID
	}
	return name
}

func (c appConnections) word() string {
	switch c {
	case connectionsOn:
		return "on"
	case connectionsStarting:
		return "starting"
	case connectionsOff:
		return "off"
	case connectionsUnread:
		return "unknown"
	}
	return ""
}

// connectionsReceipt is the receipt where connections start or are off.
func (out teamInstallOutput) connectionsReceipt(team, granted string) string {
	did := out.name + " was added to " + team + "."
	switch {
	case out.AlreadyInstalled:
		did = team + " already has this version of " + out.name + "."
	case out.updated:
		did = out.name + " was updated for " + team + "."
	}
	stands, next := "Some connections are starting. Features that need them are available once they're active.", "To check again, run:"
	if out.recording != nil {
		stands = fmt.Sprintf("Recording is starting. Agents in %s can use %s once recording is on.", shortTeamName(out.TeamID), out.recording.stopped())
	}
	if out.connections == connectionsOff {
		stands, next = "Some connections aren't active. Features that need those connections are unavailable.", "To turn them on, run:"
		if out.recording != nil {
			stands, next = recordingOff(out.recording, out.TeamID), "To turn recording back on, run:"
		}
		if out.Refused != "" {
			stands += "\nIt couldn't be turned on: " + out.Refused
		}
	}
	// The same command helps only where the key is, and only where it is this
	// app's own part that is off.
	then := next + "\n  " + shellCommand("aweb", "plugin", "install", out.Origin, "--team", out.TeamID) + "\n"
	if out.own == connectionsOff && !out.canTurnOn {
		then = "It can't be turned on from here yet.\n"
		if out.ask != "" {
			then = out.ask + " to turn it on.\n"
		} else if out.elsewhere {
			then = "Whoever keeps the key of " + team + " turns it on, on the computer that has it, with:\n  " + shellCommand("aweb", "plugin", "install", out.Origin, "--team", out.TeamID) + "\n"
		}
	}
	if first := out.recording.first(out.TeamID); first != "" {
		if out.own != connectionsOff {
			then = ""
		}
		then = first + then
	}
	return did + " " + stands + "\n\n" + then + "\nAddress: " + out.Origin + "\n" + granted + "\n"
}
