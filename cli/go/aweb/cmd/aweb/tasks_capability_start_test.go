//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A start by the pair asks the team's service which apps the team has, as the
// person who starts the agent, and gives the agent the default capabilities
// whose app is there. While the list cannot be read, it gives all of them. The
// start ends at its admission, which needs a running key holder; the agent's
// home is made by then, and says what the agent was given.
func TestAStartGivesAnAgentTheCapabilitiesOfItsTeamsApps(t *testing.T) {
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	pair := fixtureFrameworkPair(t)
	devPairCatalog(t, filepath.Join(pair, "framework"), source)
	useFramework(t, newOrgClient(t).framework)
	address := hostAddress(t)
	appListener := bindFixtureTLS(t, address, address)
	internal, err := json.Marshal([]string{appListener.origin})
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(testRegistryTLSDirectory(t), "ca.pem")
	w := newFoundedWorld(t, t.Context(), "AWEB_APP_INTERNAL_ORIGINS="+string(internal), "AWEB_APP_INTERNAL_CIDR="+address+"/32", "SSL_CERT_FILE="+ca, "AW_COMMAND_SERVER_HOST=localhost")
	world := scheduleIn(t, t.Context(), w, source, filepath.Join(pair, "framework"))
	app := &hookOrigin{version: 2}
	app.publish(hookedManifest(t, appListener.origin, "1.0.0"))
	appListener.serve(t, app)

	selection, _ := selectedFounder(t, w)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if out, err := executeMachineAdd(t.Context(), person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %+v, %v", out, err)
	}

	// The organisation's defaults: aweb's own for the app Tasks, and one of its
	// repository for the app that the team installs below.
	capability := filepath.Join(world.souls, "capabilities", "acme.fixture")
	if err := os.MkdirAll(capability, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(capability, "oats.json"), `{"capability":"acme.fixture","version":"1.0.0","description":"The fixture app.","compatibility":{"oats":">=0.24.0"},"requiresApp":"fixture"}`, 0o644)
	for _, args := range [][]string{{"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "capability"}} {
		if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", world.souls}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	file := filepath.Join(w.directory, "aweb-org.yaml")
	definition, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, file, strings.Replace(string(definition), "\nteams:\n", "\ndefaults: { capabilities: [aweb.tasks, acme.fixture] }\nteams:\n", 1), 0o644)

	harness := canonicalDir(t)
	writeFileMode(t, filepath.Join(harness, "claude"), "#!/bin/sh\nexec sleep 30\n", 0o755)
	env := append(os.Environ(), clientZoneEnv+"="+w.stack.zoneAddress(), "OATS_HOME_DIR="+canonicalDir(t), "SSL_CERT_FILE="+ca, "PATH="+harness+":"+os.Getenv("PATH"))
	env = append(env, world.mirror...)
	run := func(name string, args ...string) (string, error) {
		command := exec.CommandContext(t.Context(), name, args...)
		command.Env, command.Dir = env, w.directory
		out, err := command.CombinedOutput()
		return string(out), err
	}
	given := func(agent string) []string {
		t.Helper()
		out, err := run("node", filepath.Join(pair, "framework", frameworkbundle.LauncherName), "spawn", "reviewer", "--team", "product", "--name", agent, "--no-launch", "--json")
		if err == nil || !strings.Contains(out, "No key holder has ever asked") {
			t.Fatalf("the start did not reach its admission: %v %s", err, out)
		}
		modules, err := os.ReadDir(filepath.Join(w.directory, "agents", "reviewer", "instances", agent, ".oats", "modules"))
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, module := range modules {
			if module.Name() != "aweb.messaging" {
				names = append(names, module.Name())
			}
		}
		return names
	}
	want := func(when, agent string, capabilities ...string) {
		t.Helper()
		if got := given(agent); !slices.Equal(got, capabilities) {
			t.Fatalf("%s: the agent was given %v, want %v", when, got, capabilities)
		}
	}

	want("a person who cannot read the team's service yet", "one", "acme.fixture", "aweb.tasks")
	team := awid.BuildTeamID(w.domain, "product")
	if out, err := run(filepath.Join(pair, "aweb"), "team", "connect", "--team", team, "--human", selection.ID, "--human-domain", selection.Domain); err != nil {
		t.Fatalf("connect the person: %v %s", err, out)
	}
	want("a team without apps", "two")

	key, err := standinghome.LoadTeamKey(w.home, w.domain, "product")
	if err != nil {
		t.Fatal(err)
	}
	stack := w.stack
	stack.RegistryURL = w.pin
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	admin, adminKey, _ := member(t, t.Context(), &teamWorld{stack: stack, registry: registry, domain: w.domain, team: "product", teamID: team, teamKey: key}, "admin-agent")
	grantInstallAdmin(t, w.stack.Database, team, didOf(adminKey))
	if out, err := run(filepath.Join(pair, "aweb"), "--identity-home", admin.Root, "plugin", "install", appListener.origin); err != nil {
		t.Fatalf("install the app: %v %s", err, out)
	}
	want("a team with the fixture app", "three", "acme.fixture")

	// A permanent agent's start names no person: it is whoever is signed in here
	// (framework/lib/seat-settings.mjs appsOf).
	ask := `import { appsOf } from "` + filepath.Join(pair, "framework", "lib", "seat-settings.mjs") + `"; console.log(JSON.stringify(appsOf(process.argv[1])));`
	if out, err := run("node", "--input-type=module", "-e", ask, team); err != nil || strings.TrimSpace(out) != `{"ids":["fixture"]}` {
		t.Fatalf("what a permanent agent's start reads: %v %s", err, out)
	}
}
