package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// personTeamWorld is a real stack with a team bound to its service (registered
// and its server record published), a registered self-held person added to
// the team globally, and an agent of the team connected to the service.
type personTeamWorld struct {
	op            serviceOperator
	person        personWorld
	certificateID string
	agent         string
}

func newPersonTeamWorld(t *testing.T, ctx context.Context) personTeamWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	// The registry signs member standing, which every team request carries.
	op := newServiceOperatorWith(t, ctx, "/api", "AW_COMMAND_STANDING=true")
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	person := registeredPerson(t, ctx, op.stack, op.stack.RegistryURL, op.domain, op.controller)
	added, err := executeTeamAddMember(ctx, resolvedHome(t, op.home), teamAddMemberRequest{
		Team: "crew", Namespace: op.domain, DID: person.Person.DIDKey, DIDAW: person.Person.StableID, Name: "person", Global: true, Registry: op.pin(t),
	}, op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add the person to the team: %v", err)
	}
	agent := op.member(t, ctx)
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, agent), op.base, op.teamID, op.stack.TXTResolver()); err != nil {
		t.Fatalf("connect the agent: %v", err)
	}
	return personTeamWorld{op: op, person: person, certificateID: added.CertificateID, agent: agent}
}

// atTerminal is the person as --human selects them, at a terminal whose
// passphrase prompts are counted in prompts and whose signature descriptions
// are written to show.
func (w personTeamWorld) atTerminal(prompts *int, show *bytes.Buffer) *personSelection {
	return &personSelection{
		ID: w.person.Person.StableID, Domain: w.person.Domain, Keychain: w.person.Keychain,
		Prompt: func(string) ([]byte, error) {
			*prompts++
			return []byte(personPassphrase), nil
		},
		Terminal: func() error { return nil },
		Show:     show,
	}
}

func (w personTeamWorld) recordDir(t *testing.T) string {
	t.Helper()
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// The person installs their own membership certificate into their record on
// this machine: read signed through their keychain at a terminal, checked as
// the export checks it, and recorded with the person's pin as the
// membership's registry. The same certificate again is already installed and
// changes nothing; the ambient standing home is never touched.
func TestPersonInstallsTheirMembershipCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	ambient := treeOf(t, w.agent)
	prompts, show := 0, &bytes.Buffer{}

	out, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, show), w.op.domain, "crew", w.certificateID, false, resolver)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	want := teamFetchCertOutput{Status: "installed", TeamID: w.op.teamID, Alias: "person", CertificateID: w.certificateID, CertPath: awconfig.TeamCertificateRelativePath(w.op.teamID)}
	if out != want {
		t.Fatalf("output %+v, want %+v", out, want)
	}
	if prompts != 1 || !strings.Contains(show.String(), "Sign as "+w.person.Person.StableID) || !strings.Contains(show.String(), w.certificateID) {
		t.Fatalf("prompts %d; the person was not told what they sign: %q", prompts, show.String())
	}
	dir := w.recordDir(t)
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	membership := state.Membership(w.op.teamID)
	if state.ActiveTeam != w.op.teamID || membership == nil || membership.Alias != "person" || membership.CertPath != want.CertPath || membership.RegistryURL != w.op.pin(t) || membership.AwebURL != "" {
		t.Fatalf("recorded membership %+v (active %s)", membership, state.ActiveTeam)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, w.op.teamID)
	if err != nil {
		t.Fatal(err)
	}
	if cert.CertificateID != w.certificateID || cert.MemberDIDKey != w.person.Person.DIDKey || cert.MemberDIDAW != w.person.Person.StableID || awid.NormalizeIdentityScope(cert.IdentityScope) != awid.IdentityModeGlobal {
		t.Fatalf("installed certificate %+v", cert)
	}
	if _, err := os.Stat(filepath.Join(dir, "signing.key")); !os.IsNotExist(err) {
		t.Fatalf("the person's key was written to their record: %v", err)
	}

	installed := treeOf(t, dir)
	again, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, false, resolver)
	if err != nil || again.Status != "already_installed" {
		t.Fatalf("the same certificate again: %+v, %v", again, err)
	}
	if !reflect.DeepEqual(treeOf(t, dir), installed) {
		t.Fatal("installing the same certificate again changed the person's record")
	}
	if !reflect.DeepEqual(treeOf(t, w.agent), ambient) {
		t.Fatal("the install changed the agent's standing home")
	}

	t.Run("another certificate for the team is replaced only with --force", func(t *testing.T) {
		other := *cert
		other.CertificateID = "another-certificate"
		if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, w.op.teamID, &other); err != nil {
			t.Fatal(err)
		}
		held := treeOf(t, dir)
		_, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, false, resolver)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "certificate_conflict" {
			t.Fatalf("another certificate held: %v, want certificate_conflict", err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), held) {
			t.Fatal("a refused install changed the person's record")
		}
		replaced, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, true, resolver)
		if err != nil || replaced.Status != "installed" {
			t.Fatalf("--force: %+v, %v", replaced, err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), installed) {
			t.Fatal("--force did not install the person's certificate as a first install does")
		}
	})

	t.Run("a person changed while the passphrase was asked is refused, with nothing written", func(t *testing.T) {
		before := treeOf(t, dir)
		person := w.atTerminal(&prompts, &bytes.Buffer{})
		person.Prompt = func(string) ([]byte, error) {
			changed := *w.person.Person
			changed.RegisteredAt = "2026-12-05T00:00:00Z"
			if err := awconfig.SaveHumanRecord(&changed); err != nil {
				t.Fatal(err)
			}
			return []byte(personPassphrase), nil
		}
		defer func() {
			if err := awconfig.SaveHumanRecord(w.person.Person); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := executePersonInstallCert(ctx, person, w.op.domain, "crew", w.certificateID, true, resolver); err == nil || !strings.Contains(err.Error(), "changed after it was selected") {
			t.Fatalf("a changed person: %v", err)
		}
		after := treeOf(t, dir)
		delete(after, filepath.Join(dir, "identity.yaml"))
		delete(before, filepath.Join(dir, "identity.yaml"))
		if !reflect.DeepEqual(after, before) {
			t.Fatal("a refused install wrote the person's membership")
		}
	})
}

// personCommands are the command lines that act as a person, each with its
// operands but no person selectors.
var personCommands = map[string][]string{
	"fetch-cert": {"id", "team", "fetch-cert", "--team", "crew", "--namespace", "new.example", "--cert-id", "c1"},
	"connect":    {"workspace", "connect", "--service", "https://service.example/api"},
}

// Each person command selects the person by both selectors and no home: a
// partial or empty selection, an explicit --identity-home and an ambient home
// variable, the standing client's or aw's, are refused as usage before
// anything is read; a complete selection then needs a person at a real
// terminal, outside an agent runtime.
func TestPersonSelectorGuards(t *testing.T) {
	decoy := filepath.Join(canonicalDir(t), "decoy")
	if err := standinghome.WriteMarker(decoy); err != nil {
		t.Fatal(err)
	}
	before := treeOf(t, decoy)
	_, person := seatBindingTestDIDKey(t)
	selected := []string{"--human", person, "--human-domain", "person.example"}
	for command, operands := range personCommands {
		for name, c := range map[string]struct {
			extra   []string
			ambient string
			refuse  string
		}{
			"empty person selectors":   {[]string{"--human", "", "--human-domain", ""}, "", personSelectorsRequired},
			"--human alone":            {[]string{"--human", person}, "", personSelectorsRequired},
			"--human-domain alone":     {[]string{"--human-domain", "person.example"}, "", personSelectorsRequired},
			"an explicit home":         {append(append([]string{}, selected...), "--identity-home", decoy), "", personHomeConflict},
			"an ambient standing home": {selected, standinghome.EnvVar, personHomeConflict},
			"an ambient aw home":       {selected, "AWEB_IDENTITY_HOME", personHomeConflict},
			"an agent runtime":         {selected, "OATS_INSTANCE_HOME", "needs a human at a"},
		} {
			t.Run(command+"/"+name, func(t *testing.T) {
				t.Setenv(standinghome.EnvVar, "")
				t.Setenv("AWEB_IDENTITY_HOME", "")
				if c.ambient != "" {
					t.Setenv(c.ambient, decoy)
				}
				var stdout, stderr bytes.Buffer
				exit := runCLI(append(append(append([]string{}, operands...), c.extra...), "--json"), &stdout, &stderr)
				if exit == 0 || !strings.Contains(stdout.String(), c.refuse) {
					t.Fatalf("exit %d, stdout %s, stderr %s; want a refusal saying %q", exit, stdout.String(), stderr.String(), c.refuse)
				}
				if c.refuse != "needs a human at a" && (exit != 2 || !strings.Contains(stdout.String(), `"code":"error"`)) {
					t.Fatalf("exit %d, stdout %s; want a usage refusal", exit, stdout.String())
				}
			})
		}
	}
	if !reflect.DeepEqual(treeOf(t, decoy), before) {
		t.Fatal("the person guards changed the standing home")
	}
}

// installed is the world with the person's certificate installed into their
// record.
func (w personTeamWorld) installed(t *testing.T, ctx context.Context) personTeamWorld {
	t.Helper()
	prompts := 0
	if _, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, false, w.op.stack.TXTResolver()); err != nil {
		t.Fatalf("install the person's certificate: %v", err)
	}
	return w
}

// The person connects to the service their team's verified server record
// names, unlocking their key once at their terminal: the service answers that
// it verified a human, and the person's record binds the membership to that
// service. Nothing is written to any
// standing home.
func TestPersonConnectsAsAHuman(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).installed(t, ctx)
	resolver := w.op.stack.TXTResolver()
	dir := w.recordDir(t)
	ambient := treeOf(t, w.agent)

	t.Run("a service the team's server record does not name is refused before contact", func(t *testing.T) {
		prompts, before := 0, treeOf(t, dir)
		other := strings.Replace(w.op.base, "/api", "/other", 1)
		if _, err := executePersonConnect(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), other, "", resolver); err == nil || !strings.Contains(err.Error(), "verified team server record") {
			t.Fatalf("another service: %v", err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), before) {
			t.Fatal("a refused connect wrote the person's record")
		}
	})

	prompts, show := 0, &bytes.Buffer{}
	out, err := executePersonConnect(ctx, w.atTerminal(&prompts, show), w.op.base, "", resolver)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if out.Status != "connected" || out.TeamID != w.op.teamID || out.Alias != "person" || out.AwebURL != w.op.base || out.WorkspaceID == "" ||
		out.StableID != w.person.Person.StableID || out.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("connect answered %+v", out)
	}
	if prompts != 1 || !strings.Contains(show.String(), "Sign as "+w.person.Person.StableID) || !strings.Contains(show.String(), w.op.base) {
		t.Fatalf("prompts %d; the person was not told what they sign: %q", prompts, show.String())
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	if membership := state.Membership(w.op.teamID); membership == nil || membership.AwebURL != w.op.base || state.ActiveTeam != w.op.teamID {
		t.Fatalf("recorded membership %+v (active %s)", membership, state.ActiveTeam)
	}
	if !reflect.DeepEqual(treeOf(t, w.agent), ambient) {
		t.Fatal("the person's connect changed the agent's standing home")
	}

	t.Run("the person's record is bound to one service", func(t *testing.T) {
		prompts := 0
		other := strings.Replace(w.op.base, "/api", "/other", 1)
		if _, err := executePersonConnect(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), other, "", resolver); err == nil || !strings.Contains(err.Error(), "already records another service") || prompts != 0 {
			t.Fatalf("another service for a bound membership: %v (prompts %d)", err, prompts)
		}
	})
}

// A membership the person cannot use is refused before their key is asked
// for: none installed, a certificate that does not name the person at their
// key, and one installed from another registry than the person's.
func TestPersonConnectRefusesAMembershipItCannotUse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	connect := func(t *testing.T, want string) {
		t.Helper()
		prompts := 0
		if _, err := executePersonConnect(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.base, "", resolver); err == nil || !strings.Contains(err.Error(), want) || prompts != 0 {
			t.Fatalf("connect: %v (prompts %d), want a refusal saying %q before the key is asked for", err, prompts, want)
		}
	}
	connect(t, "fetch-cert --human")
	w.installed(t, ctx)
	dir := w.recordDir(t)
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, w.op.teamID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a certificate naming another key", func(t *testing.T) {
		other := *cert
		other.MemberDIDKey = didOf(newKey(t))
		if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, w.op.teamID, &other); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, w.op.teamID, cert); err != nil {
				t.Fatal(err)
			}
		}()
		connect(t, "not human "+w.person.Person.StableID)
	})

	t.Run("a membership installed from another registry", func(t *testing.T) {
		moved := *state
		moved.Memberships = append([]awconfig.TeamMembership(nil), state.Memberships...)
		moved.Memberships[0].RegistryURL = "https://registry.elsewhere.example"
		if err := awconfig.SaveTeamStateToIdentityHome(dir, &moved); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := awconfig.SaveTeamStateToIdentityHome(dir, state); err != nil {
				t.Fatal(err)
			}
		}()
		connect(t, "not the person's registry")
	})
}

// A service that does not verify the person as a human is refused, and the
// person's record is not bound to it: the team's server record names a
// service that answers the connect as an agent's.
func TestPersonConnectRefusesAServiceThatDoesNotVerifyAHuman(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).installed(t, ctx)
	connects := 0
	service := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/connect" {
			http.NotFound(rw, r)
			return
		}
		connects++
		_ = json.NewEncoder(rw).Encode(map[string]any{"agent_type": "agent", "team_id": w.op.teamID, "alias": "person", "workspace_id": "w1"})
	}))
	defer service.Close()
	base := strings.Replace(service.URL, "127.0.0.1", "localhost", 1) + "/api"
	// The registry keeps a server record only for a later issued_at, to the
	// second, than the one the world published.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	w.op.setServer(t, base).answer(t, serverKeys...)
	dir := w.recordDir(t)
	before := treeOf(t, dir)
	prompts := 0
	if _, err := executePersonConnect(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), base, "", w.op.stack.TXTResolver()); err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("a service answering an agent's connect: %v", err)
	}
	if connects != 1 || !reflect.DeepEqual(treeOf(t, dir), before) {
		t.Fatalf("connects %d; a refused connect wrote the person's record", connects)
	}
}
