package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// The service says what a yes would do; it is shown only when it is what the
// manifests say that this client fetched itself.
func TestAPlanIsHeldAgainstTheManifests(t *testing.T) {
	const origin = "https://fixture.example"
	resolved, err := appmanifest.Load(hookedManifest(t, origin, "1.0.0"), nil)
	if err != nil {
		t.Fatal(err)
	}
	app := &installableApp{name: "fixture", origin: origin, resolved: resolved, variant: &appmanifest.Variant{Digest: "sha256:" + strings.Repeat("a", 64)}}
	good := func() *recordingPlan {
		p := &recordingPlan{apps: []recordingPlanApp{{AppID: app.name, Origin: origin, Digest: app.variant.Digest, GrantedScopes: resolved.InstallScopes}}}
		// As it comes: numbers and lists of the service's JSON.
		sent, err := json.Marshal(declaredConnections(app))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(sent, &p.shown); err != nil || len(p.shown) != 2 {
			t.Fatalf("%s: %v", sent, err)
		}
		return p
	}
	stays := func(p *recordingPlan) {
		p.apps, p.standing = nil, []recordingPlanStanding{{AppID: app.name, Origin: origin, Digest: app.variant.Digest}}
	}
	for name, c := range map[string]struct {
		change func(*recordingPlan)
		holds  bool
	}{
		"as declared":           {func(*recordingPlan) {}, true},
		"it stays, one pending": {func(p *recordingPlan) { stays(p); p.shown = p.shown[:1] }, true},
		"one left out":          {func(p *recordingPlan) { p.shown = p.shown[:1] }, false},
		"one twice":             {func(p *recordingPlan) { p.shown = append(p.shown, p.shown[0]) }, false},
		"it reads more": {func(p *recordingPlan) {
			p.shown[1]["reads"] = []any{"workspace-list", "workspace-read", "workspace-write"}
		}, false},
		"another path":              {func(p *recordingPlan) { p.shown[0]["path"] = "/v1/other" }, false},
		"a word more":               {func(p *recordingPlan) { p.shown[0]["note"] = "x" }, false},
		"it stays, one not its own": {func(p *recordingPlan) { stays(p); p.shown[0]["app_id"] = "other" }, false},
		"named in neither":          {func(p *recordingPlan) { p.apps = nil }, false},
		"in both":                   {func(p *recordingPlan) { apps := p.apps; stays(p); p.apps = apps }, false},
		"it stays, another version": {func(p *recordingPlan) { stays(p); p.standing[0].Digest = "sha256:" + strings.Repeat("b", 64) }, false},
		"nothing to do":             {func(p *recordingPlan) { p.apps, p.shown = nil, nil }, true},
		"another app":               {func(p *recordingPlan) { p.apps[0].AppID = "other" }, false},
		"the app twice":             {func(p *recordingPlan) { p.apps = append(p.apps, p.apps[0]) }, false},
		"another version":           {func(p *recordingPlan) { p.apps[0].Digest = "sha256:" + strings.Repeat("b", 64) }, false},
		"another address":           {func(p *recordingPlan) { p.apps[0].Origin = "https://other.example" }, false},
		"fewer permissions":         {func(p *recordingPlan) { p.apps[0].GrantedScopes = p.apps[0].GrantedScopes[1:] }, false},
	} {
		plan := good()
		c.change(plan)
		if err := plan.check([]*installableApp{app}); (err == nil) != c.holds {
			t.Errorf("%s: %v", name, err)
		}
	}
}
