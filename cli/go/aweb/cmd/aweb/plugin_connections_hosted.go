package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// Where the service holds the team's key and the person keeps their own, their
// signed request is their yes: the service installs, and signs the one act that
// turns the connections on, or neither.
const (
	recordingPlansPath = "/v1/organisations/recording-plans"
	recordingsPath     = "/v1/organisations/recordings"
	// recordingWait is how long the command stays for the service to come to it.
	recordingWait = 20 * time.Second
	recordingPoll = time.Second
)

type recordingPlanApp struct {
	AppID              string   `json:"app_id"`
	Origin             string   `json:"origin"`
	Digest             string   `json:"digest"`
	GrantedScopes      []string `json:"granted_scopes"`
	ExpectedGeneration *int64   `json:"expected_generation"`
	// SwitchedOff is that the team has this version, with a connection that
	// somebody ended.
	SwitchedOff bool `json:"switched_off"`
}

type recordingPlanStanding struct {
	AppID  string `json:"app_id"`
	Origin string `json:"origin"`
	Digest string `json:"digest"`
}

// recordingPlan is what a yes would do, as the service says and as checked
// against the manifests that this client fetched. Apps, Standing and Shown are
// kept as they came, for the request repeats them.
type recordingPlan struct {
	Recording string          `json:"recording"`
	Apps      json.RawMessage `json:"apps"`
	Standing  json.RawMessage `json:"standing"`
	Shown     json.RawMessage `json:"shown"`
	apps      []recordingPlanApp
	// standing are the team's already and stay, with a connection that is off.
	standing []recordingPlanStanding
	shown    []map[string]any
}

// errNoRecordingPlans is a service without these routes.
var errNoRecordingPlans = errors.New("the service has no recording plans")

// askRecordingPlan asks for the plan for asked and refuses one that isn't what
// their manifests say. Nothing is changed by it.
func askRecordingPlan(ctx context.Context, client *aweb.Client, asked []*installableApp) (*recordingPlan, error) {
	named := make([]map[string]string, 0, len(asked))
	for _, app := range asked {
		named = append(named, map[string]string{"origin": app.origin, "digest": app.variant.Digest})
	}
	var plan recordingPlan
	if err := client.Post(ctx, recordingPlansPath, map[string]any{"apps": named}, &plan); err != nil {
		var answer *awid.APIError
		if errors.As(err, &answer) && (answer.StatusCode == http.StatusNotFound || answer.StatusCode == http.StatusMethodNotAllowed) && awid.DescribeError(err).Reason == "" {
			return nil, errNoRecordingPlans
		}
		return nil, err
	}
	if err := errors.Join(json.Unmarshal(plan.Apps, &plan.apps), json.Unmarshal(plan.Standing, &plan.standing), json.Unmarshal(plan.Shown, &plan.shown)); err != nil {
		return nil, fmt.Errorf("read the service's plan: %w", err)
	}
	if err := plan.check(asked); err != nil {
		return nil, refuse("recording_plan_mismatch", "The service would do something else than the apps say: %v. Nothing has changed.", err)
	}
	return &plan, nil
}

// check holds the plan against the manifests: an app that it installs is one
// that was asked for, at that digest and with exactly what it requests, and
// shows every connection that its manifest declares; one that stays shows only
// such.
func (p *recordingPlan) check(asked []*installableApp) error {
	installs, stays := map[string]bool{}, map[string]bool{}
	for _, one := range p.apps {
		i := slices.IndexFunc(asked, func(app *installableApp) bool { return app.name == one.AppID })
		if i < 0 || installs[one.AppID] {
			return fmt.Errorf("it names %q, which wasn't asked for once", one.AppID)
		}
		if asked[i].origin != one.Origin || asked[i].variant.Digest != one.Digest {
			return fmt.Errorf("it names another version of %s", one.AppID)
		}
		if !slices.Equal(ownerActNames(one.GrantedScopes), ownerActNames(asked[i].resolved.InstallScopes)) {
			return fmt.Errorf("it names other permissions for %s", one.AppID)
		}
		installs[one.AppID] = true
	}
	for _, one := range p.standing {
		i := slices.IndexFunc(asked, func(app *installableApp) bool { return app.name == one.AppID })
		if i < 0 || installs[one.AppID] || stays[one.AppID] || asked[i].origin != one.Origin || asked[i].variant.Digest != one.Digest {
			return fmt.Errorf("it names %q as the team's in another way than asked for", one.AppID)
		}
		stays[one.AppID] = true
	}
	left := append([]map[string]any{}, p.shown...)
	for _, app := range asked {
		if !installs[app.name] && !stays[app.name] {
			continue
		}
		for _, declared := range declaredConnections(app) {
			i := slices.IndexFunc(left, func(shown map[string]any) bool { return sameJSON(shown, declared) })
			if i >= 0 {
				left = slices.Delete(left, i, i+1)
			} else if installs[app.name] {
				return fmt.Errorf("it leaves out a connection of %s", app.name)
			}
		}
	}
	if len(left) > 0 {
		return errors.New("it shows a connection that isn't one of these apps'")
	}
	return nil
}

// declaredConnections are app's connections as the plan shows them: what an
// owner act says of each, without what only an installation gives it.
func declaredConnections(app *installableApp) []map[string]any {
	hooks := app.resolved.Hooks
	if hooks == nil {
		hooks = &appmanifest.ResolvedHooks{}
	}
	declared := []map[string]any{}
	for _, one := range hooks.Registrations {
		tool, _ := app.resolved.Tool(one.Tool)
		declared = append(declared, map[string]any{
			"app_id": app.name, "kind": "registration", "catalog_id": one.CatalogID, "catalog_version": one.CatalogVersion, "hook": one.Hook,
			"tool": one.Tool, "method": tool.Method, "path": tool.Path, "scopes": ownerActNames(one.Scopes),
		})
	}
	for _, one := range hooks.Productions {
		declared = append(declared, map[string]any{
			"app_id": app.name, "kind": "production", "catalog_id": one.CatalogID, "catalog_version": one.CatalogVersion, "hook": one.Hook,
			"reads": ownerActNames(one.Reads),
		})
	}
	return declared
}

func sameJSON(a, b any) bool {
	one, errOne := json.Marshal(a)
	other, errOther := json.Marshal(b)
	return errOne == nil && errOther == nil && bytes.Equal(one, other)
}

type recordingAnswer struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Code  string `json:"code"`
}

// request sends the person's yes to the plan and waits a moment for what comes
// of it. The same request is sent again when its answer is lost: its ID makes
// it one. An error is that nothing was changed, or that nobody knows; refused
// is why nothing was turned on, and waits that the service hasn't come to it.
func (p *recordingPlan) request(ctx context.Context, client *aweb.Client) (refused string, waits bool, err error) {
	id, err := awid.GenerateUUID4()
	if err != nil {
		return "", false, err
	}
	body := map[string]any{"v": 1, "request_id": id, "apps": p.Apps, "standing": p.Standing, "shown": p.Shown}
	var answer recordingAnswer
	for try := 0; ; try++ {
		err := client.Post(ctx, recordingsPath, body, &answer)
		if err == nil {
			break
		}
		var said *awid.APIError
		if try > 0 || errors.As(err, &said) && said.StatusCode < 500 {
			return "", false, requestRefused(err)
		}
	}
	if answer.ID == "" {
		return "", false, errors.New("the service took the request and named no ID for it")
	}
	deadline := time.Now().Add(recordingWait)
	for answer.State == "on_its_way" && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", true, nil
		case <-time.After(recordingPoll):
		}
		next := recordingAnswer{}
		if err := client.Get(ctx, recordingsPath+"/"+url.PathEscape(answer.ID), &next); err == nil {
			answer.State, answer.Code = next.State, next.Code
		}
	}
	if answer.State == "refused" {
		return strings.TrimSpace("the service didn't turn it on " + awid.SanitizeErrorText(answer.Code)), false, nil
	}
	return "", answer.State == "on_its_way", nil
}

// requestRefused says what the service's refusal of a request means here.
func requestRefused(err error) error {
	switch awid.DescribeError(err).Reason {
	case "changed", "manifest_changed":
		return refuse("recording_plan_changed", "What you were shown has changed meanwhile. Nothing was changed by this command. Run it again to see how it is now.")
	case "already_asking":
		return refuse("recording_on_its_way", "An earlier yes for this team is still on its way. Nothing was changed by this command. Run it again in a minute.")
	case "not_a_current_holder":
		return refuse("recording_not_yours", "%s to do this: you can't, or can't any more. Nothing was changed by this command.", readNotHolder(err).whom("your organisation"))
	case "not_connected", "evidence_unavailable":
		return refuse("recording_not_ready", "The team's service couldn't check your membership just now. Nothing was changed by this command. Run it again in a minute.")
	}
	return fmt.Errorf("ask for the app and its connections: %w", err)
}

// notHolder is the refusal of a person who may not say this yes: who can, and
// for which of the two parts.
type notHolder struct {
	Operation string `json:"operation"`
	Ask       string `json:"ask"`
}

// whom says whom of the organisation at domain to ask.
func (who *notHolder) whom(domain string) string {
	if who.Ask == "" {
		return "Ask an administrator of " + domain
	}
	return "Ask " + who.Ask + " at " + domain
}

func readNotHolder(err error) *notHolder {
	var answer *awid.APIError
	if awid.DescribeError(err).Reason != "not_a_current_holder" || !errors.As(err, &answer) {
		return nil
	}
	var body struct {
		notHolder
		Detail json.RawMessage `json:"detail"`
	}
	_ = json.Unmarshal([]byte(answer.Body), &body)
	who := body.notHolder
	if who.Ask == "" {
		_ = json.Unmarshal(body.Detail, &who)
	}
	who.Ask = appWords(who.Ask)
	return &who
}

// planHosted asks the service for the plan where it keeps the team's key, for
// app and always for the one that records it: after a refused yes that one's
// connections are off too. It leaves the turn as it is where the service has no
// such way.
func (t *connectionsTurn) planHosted(ctx context.Context, client *aweb.Client, team, name string, app *installableApp, needed, already bool, fetch func(string) (*installableApp, error)) error {
	asked := []*installableApp{app}
	if t.recording != nil && t.recording.other != nil {
		recorder, err := fetch(t.recording.other.Origin)
		if err != nil {
			if needed {
				return refuse("recorder_away", "%s, which records the use of %s, didn't answer. Nothing has changed. Try again in a moment.", t.recording.recorder, name)
			}
			return nil
		}
		asked = append(asked, recorder)
	}
	plan, err := askRecordingPlan(ctx, client, asked)
	if errors.Is(err, errNoRecordingPlans) {
		return nil
	}
	domain, _, _ := awid.ParseTeamID(team)
	if err != nil {
		if who := readNotHolder(err); who != nil {
			t.ask = who.whom(domain)
			// An app that nobody can use unrecorded is not added without.
			if needed || who.Operation == "apps.install" || t.recording != nil && t.recording.other != nil {
				return refuse("recording_not_yours", "Nothing has changed. %s to install or update %s for %s and turn its connections on.", t.ask, name, teamInWords(team))
			}
			return nil
		}
		var own *refusal
		switch reason := awid.DescribeError(err).Reason; {
		case errors.As(err, &own):
			return err
		case reason == "manifest_changed":
			return requestRefused(err)
		case reason == "approval_required", !needed:
			return nil
		}
		return connectionsNotRead(name, team)
	}
	switch {
	case plan.Recording == "on_its_way":
		t.waits = true
	case len(plan.shown) > 0:
		t.hosted, t.asked = plan, asked
		wasOff := slices.ContainsFunc(plan.apps, func(one recordingPlanApp) bool { return one.AppID == app.name && one.SwitchedOff })
		t.again, t.wasOff = wasOff && already, wasOff && !already
	}
	return nil
}

// lines are what the plan turns on, for each app by its name, and what it adds
// besides app.
func (t *connectionsTurn) hostedLines(name string) (beside string, lines string) {
	var added, on strings.Builder
	for i, app := range t.asked {
		called := name
		if i > 0 {
			called = t.recording.recorder
			if slices.ContainsFunc(t.hosted.apps, func(one recordingPlanApp) bool { return one.AppID == app.name }) {
				if slices.ContainsFunc(t.hosted.apps, func(one recordingPlanApp) bool { return one.AppID == app.name && one.SwitchedOff }) {
					fmt.Fprintf(&added, "A connection of %s was switched off, and is turned on again.\n", called)
				}
				fmt.Fprintf(&added, "%s (%s) is added or updated too. Requested permissions: %s\n", called, app.origin, namesOrNone(app.resolved.InstallScopes))
			}
		}
		for _, one := range t.hosted.shown {
			if one["app_id"] != app.name {
				continue
			}
			for _, declared := range declaredConnections(app) {
				if !sameJSON(one, declared) {
					continue
				}
				if declared["kind"] == "registration" {
					fmt.Fprintf(&on, "  %s receives %s (permissions: %s)\n", called, declared["hook"], namesOrNone(declared["scopes"].([]string)))
				} else {
					fmt.Fprintf(&on, "  %s sends %s (reads: %s)\n", called, declared["hook"], namesOrNone(declared["reads"].([]string)))
				}
			}
		}
	}
	return added.String(), on.String()
}
