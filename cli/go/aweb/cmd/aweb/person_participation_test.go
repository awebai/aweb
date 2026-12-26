package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/awebai/aw/aweb/internal/signaturewire"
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
	return newPersonTeamWorldWith(t, ctx, false)
}

// newOutsidePersonTeamWorld is newPersonTeamWorld with a person whose ID
// another namespace issued, at a second registry: their issuer and registry
// are not the team's.
func newOutsidePersonTeamWorld(t *testing.T, ctx context.Context) personTeamWorld {
	t.Helper()
	return newPersonTeamWorldWith(t, ctx, true)
}

func newPersonTeamWorldWith(t *testing.T, ctx context.Context, outside bool, serviceEnv ...string) personTeamWorld {
	t.Helper()
	return newPersonTeamWorldBehind(t, ctx, outside, func(string) {}, serviceEnv...)
}

// newPersonTeamWorldBehind is newPersonTeamWorldWith with a proxy before the
// service, which is told the service's listener before anybody calls it.
func newPersonTeamWorldBehind(t *testing.T, ctx context.Context, outside bool, listens func(listener string), serviceEnv ...string) personTeamWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	// The registry signs member standing (AW_COMMAND_STANDING), and the
	// service requires it on every ordinary team request
	// (AWEB_MEMBER_STANDING).
	env := append([]string{"AW_COMMAND_STANDING=true", "AWEB_MEMBER_STANDING=true"}, serviceEnv...)
	idDomain, idKey := freshDomain(t), newKey(t)
	if outside {
		env = append(env, "AW_COMMAND_TEAM_REGISTRY_DOMAIN="+idDomain, "AW_COMMAND_TEAM_REGISTRY_CONTROLLER="+didOf(idKey))
	}
	op := newServiceOperatorWith(t, ctx, "/api", env...)
	listens(op.stack.ServerListenerURL)
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	var person personWorld
	if outside {
		registry := awid.NewAWIDRegistryClient(op.stack.RegistryHTTPClient(t), op.stack.TXTResolver())
		if err := registry.Resolver.TrustRegistryOrigin(op.stack.TeamRegistryURL); err != nil {
			t.Fatal(err)
		}
		if _, err := registry.RegisterNamespaceAt(ctx, op.stack.TeamRegistryURL, idDomain, didOf(idKey), idKey); err != nil {
			t.Fatalf("register the person's namespace: %v", err)
		}
		person = registeredPerson(t, ctx, op.stack, op.stack.TeamRegistryURL, idDomain, idKey)
	} else {
		person = registeredPerson(t, ctx, op.stack, op.stack.RegistryURL, op.domain, op.controller)
	}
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

	out, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, show), w.op.domain, "crew", w.certificateID, "", false, resolver)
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
	again, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, "", false, resolver)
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
		_, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, "", false, resolver)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "certificate_conflict" {
			t.Fatalf("another certificate held: %v, want certificate_conflict", err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), held) {
			t.Fatal("a refused install changed the person's record")
		}
		replaced, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, "", true, resolver)
		if err != nil || replaced.Status != "installed" {
			t.Fatalf("--force: %+v, %v", replaced, err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), installed) {
			t.Fatal("--force did not install the person's certificate as a first install does")
		}
	})

	t.Run("a damaged certificate with the same id is refused, and --force restores it", func(t *testing.T) {
		damaged := *cert
		damaged.Signature = cert.Signature[:len(cert.Signature)-4] + "AAAA"
		if damaged.Signature == cert.Signature {
			damaged.Signature = cert.Signature[:len(cert.Signature)-4] + "BBBB"
		}
		if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, w.op.teamID, &damaged); err != nil {
			t.Fatal(err)
		}
		held := treeOf(t, dir)
		_, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, "", false, resolver)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "certificate_conflict" {
			t.Fatalf("a damaged certificate held: %v, want certificate_conflict", err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), held) {
			t.Fatal("a refused install changed the person's record")
		}
		restored, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, "", true, resolver)
		if err != nil || restored.Status != "installed" {
			t.Fatalf("--force: %+v, %v", restored, err)
		}
		if !reflect.DeepEqual(treeOf(t, dir), installed) {
			t.Fatal("--force did not restore the person's certificate as a first install writes it")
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
		if _, err := executePersonInstallCert(ctx, person, w.op.domain, "crew", w.certificateID, "", true, resolver); err == nil || !strings.Contains(err.Error(), "changed after it was selected") {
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
	"connect":    {"team", "connect", "--service", "https://service.example/api"},
	"mail send":  {"mail", "send", "--to", "seat", "--subject", "Review", "--body", "Please review"},
	"mail inbox": {"mail", "inbox"},
	"mail show":  {"mail", "show", "--message-id", "m1"},
	"mail reply": {"mail", "reply", "m1", "--body", "Thanks"},
	"team join":  {"team", "join"},
}

// Each person command selects the person by both selectors and no home: a
// partial or empty selection, an explicit --identity-home and an ambient home
// variable, the standing client's or aw's, are refused as usage before
// anything is read; a complete selection then needs a person at a real
// terminal, outside an agent runtime.
func TestPersonSelectorGuards(t *testing.T) {
	const agentRuntimeRefusal = "you are inside an agent session (OATS_INSTANCE_HOME is set)"
	t.Setenv("HOME", canonicalDir(t))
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
			"an agent runtime":         {selected, "OATS_INSTANCE_HOME", agentRuntimeRefusal},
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
				if c.refuse != agentRuntimeRefusal && (exit != 2 || !strings.Contains(stdout.String(), `"code":"error"`)) {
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
	if _, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "crew", w.certificateID, w.op.pin(t), false, w.op.stack.TXTResolver()); err != nil {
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
// key, and one whose recorded team registry does not hold the team, whose
// server record is read there before any signature.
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

	t.Run("a membership recorded at a registry that does not hold the team", func(t *testing.T) {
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
		connect(t, "read team server for "+w.op.teamID)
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

// connected is the installed world with the person's membership connected
// to the team's service.
func (w personTeamWorld) connected(t *testing.T, ctx context.Context) personTeamWorld {
	t.Helper()
	w = w.installed(t, ctx)
	prompts := 0
	if _, err := executePersonConnect(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.base, "", w.op.stack.TXTResolver()); err != nil {
		t.Fatalf("connect the person: %v", err)
	}
	return w
}

// asPerson makes the command line's selected person this world's, at a
// terminal whose passphrase prompts are counted in prompts.
func (w personTeamWorld) asPerson(t *testing.T, prompts *int) {
	t.Helper()
	previous := personAt
	personAt = func(p *personSelection) {
		p.Keychain = w.person.Keychain
		p.Prompt = func(string) ([]byte, error) {
			*prompts++
			return []byte(personPassphrase), nil
		}
		p.Terminal = func() error { return nil }
	}
	t.Cleanup(func() { personAt = previous })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
}

// personRun runs the command line as the person, failing a successful run
// that did not ask for the passphrase exactly once.
func (w personTeamWorld) personRun(t *testing.T, prompts *int, args ...string) commandRun {
	t.Helper()
	before := *prompts
	var stdout, stderr bytes.Buffer
	args = append(append(args, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain), "--json")
	exit := runCLI(args, &stdout, &stderr)
	if got := *prompts - before; exit == 0 && got != 1 {
		t.Fatalf("%v asked for the passphrase %d times, want once; stderr %s", args, got, stderr.String())
	}
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

// signatures are the signature descriptions a person's run showed.
func (r commandRun) signatures(t *testing.T, person string) []string {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(string(r.stderr), "\n") {
		if strings.HasPrefix(line, "Sign as "+person+" to signature ") {
			lines = append(lines, line)
		}
	}
	return lines
}

// agentRun runs the command line as the world's connected agent.
func (w personTeamWorld) agentRun(t *testing.T, args ...string) commandRun {
	t.Helper()
	return runCommandLine(t, w.op.stack.TXTResolver(), w.agent, args...)
}

// inbox is the run's answer as a mail inbox: mail inbox's, and mail show
// --message-id's.
func (r commandRun) inbox(t *testing.T) awid.InboxResponse {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d: %s %s", r.exit, r.stdout, r.stderr)
	}
	var inbox awid.InboxResponse
	if err := json.Unmarshal(r.stdout, &inbox); err != nil {
		t.Fatalf("inbox answer %s: %v", r.stdout, err)
	}
	return inbox
}

// message is the inbox's message with id, failing when it is absent.
func message(t *testing.T, inbox awid.InboxResponse, id string) awid.InboxMessage {
	t.Helper()
	for _, msg := range inbox.Messages {
		if msg.MessageID == id {
			return msg
		}
	}
	t.Fatalf("message %s is not in %+v", id, inbox.Messages)
	return awid.InboxMessage{}
}

// The person mails the team as themselves, plaintext, through the four mail
// commands, each unlocking their key once at the terminal and describing
// every signature as aw does: the agent receives the person's mail, verified
// as theirs, and answers it in its conversation; the person reads the answer
// in their inbox and by its id, and replies in the same conversation, which
// the agent receives. The person's key never leaves their keychain and no
// standing home is selected or written.
func TestPersonMailsTheirTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	id := w.person.Person.StableID
	described := func(t *testing.T, run commandRun, want string) {
		t.Helper()
		signatures := run.signatures(t, id)
		if len(signatures) == 0 {
			t.Fatalf("no signature was described: %s", run.stderr)
		}
		for _, signature := range signatures {
			if !strings.Contains(signature, want) {
				t.Fatalf("signature %q does not say %q", signature, want)
			}
		}
	}

	run := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Review", "--body", "Please review")
	sent := run.answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "status")
	described(t, run, fmt.Sprintf(`mail to "seat"; subject "Review"; body sha256 %.12x`, sha256.Sum256([]byte("Please review"))))
	sentID, conversation := sent["message_id"].(string), sent["conversation_id"].(string)
	if want := "Sending as person in " + w.op.teamID + ", at " + w.op.base + ".\n"; !strings.HasPrefix(string(run.stderr), want) {
		t.Fatalf("the send did not say who it is from: %q, want %q", run.stderr, want)
	}

	received := message(t, w.agentRun(t, "mail", "inbox").inbox(t), sentID)
	if received.FromAlias != "person" || received.FromStableID != id || received.FromDID != w.person.Person.DIDKey ||
		received.Subject != "Review" || received.Body != "Please review" || received.VerificationStatus != awid.Verified {
		t.Fatalf("the agent received %+v, want the person's verified mail", received)
	}
	answer := w.agentRun(t, "mail", "reply", sentID, "--body", "Reviewed").answer(t, "conversation_id", "delivered_at", "message_id", "recipient_stable_id", "status")
	answerID := answer["message_id"].(string)
	if answer["conversation_id"] != conversation {
		t.Fatalf("the agent answered in %v, want conversation %s", answer["conversation_id"], conversation)
	}

	run = w.personRun(t, &prompts, "mail", "inbox")
	described(t, run, "aweb mail inbox")
	if got := message(t, run.inbox(t), answerID); got.FromAlias != "seat" || got.Body != "Reviewed" || got.ConversationID != conversation || got.VerificationStatus != awid.Verified {
		t.Fatalf("the person's inbox shows %+v, want the agent's verified answer", got)
	}
	run = w.personRun(t, &prompts, "mail", "show", "--message-id", answerID)
	described(t, run, "aweb mail show")
	if got := message(t, run.inbox(t), answerID); got.Body != "Reviewed" {
		t.Fatalf("the person's show answered %+v", got)
	}

	// Their own events say that it waits for them, and leave it unread.
	if run := w.agentRun(t, "mail", "reply", sentID, "--body", "One more thing"); run.exit != 0 {
		t.Fatalf("the agent's further mail: exit %d: %s", run.exit, run.stdout)
	}
	var events, said bytes.Buffer
	exit := runCLI([]string{"events", "stream", "--timeout", "10", "--human", id, "--human-domain", w.person.Domain, "--json"}, &events, &said)
	run = commandRun{stdout: events.Bytes(), stderr: said.Bytes(), exit: exit}
	described(t, run, "aweb events stream")
	arrived := false
	for _, event := range eventLines(string(run.stdout)) {
		arrived = arrived || event["type"] == string(awid.AgentEventActionableMail) && event["conversation_id"] == conversation
	}
	if run.exit != 0 || !arrived {
		t.Fatalf("the person's events: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	if got := w.personRun(t, &prompts, "mail", "inbox").inbox(t); len(got.Messages) != 1 || got.Messages[0].Body != "One more thing" {
		t.Fatalf("after the events the person's inbox shows %+v, want the unread mail", got)
	}

	run = w.personRun(t, &prompts, "mail", "reply", answerID, "--body", "Thanks")
	reply := run.answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "status")
	described(t, run, fmt.Sprintf(`mail to "reply source %s"; subject "read source to determine reply subject"; body sha256 %.12x`, answerID, sha256.Sum256([]byte("Thanks"))))
	if reply["conversation_id"] != conversation {
		t.Fatalf("the person replied in %v, want conversation %s", reply["conversation_id"], conversation)
	}
	if got := message(t, w.agentRun(t, "mail", "inbox").inbox(t), reply["message_id"].(string)); got.FromStableID != id || got.Body != "Thanks" || got.ConversationID != conversation || got.VerificationStatus != awid.Verified {
		t.Fatalf("the agent received %+v, want the person's verified reply", got)
	}

	// A page with more continues as the person.
	if run := w.agentRun(t, "mail", "send", "--to", "person", "--subject", "Next", "--body", "Next one"); run.exit != 0 {
		t.Fatalf("the agent's second mail: exit %d: %s", run.exit, run.stdout)
	}
	before := prompts
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"mail", "inbox", "--show-all", "--limit", "1", "--human", id, "--human-domain", w.person.Domain}, &stdout, &stderr); exit != 0 || prompts-before != 1 {
		t.Fatalf("the person's paged inbox: exit %d, prompts %d: %s %s", exit, prompts-before, stdout.String(), stderr.String())
	}
	if want := "Continue with: aweb mail inbox --human " + id + " --human-domain " + w.person.Domain + " --show-all --limit 1 --cursor "; !strings.Contains(stdout.String(), want) {
		t.Fatalf("the person's paged inbox %q does not continue with %q", stdout.String(), want)
	}

	if _, err := os.Stat(filepath.Join(w.recordDir(t), "signing.key")); !os.IsNotExist(err) {
		t.Fatalf("the person's key was written beside their record: %v", err)
	}
}

// A person's mail is refused before their key is asked for when it cannot be
// what they asked: an encrypted send or reply, since none of their encryption
// keys is on this machine, and any mail before their membership is connected
// to a service.
func TestPersonMailRefusesBeforeTheKeyIsAskedFor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).installed(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	refused := func(t *testing.T, want string, args ...string) {
		t.Helper()
		run := w.personRun(t, &prompts, args...)
		if run.exit == 0 || !strings.Contains(string(run.stdout), want) || prompts != 0 {
			t.Fatalf("%v: exit %d, prompts %d, stdout %s; want a refusal saying %q before the key is asked for", args, run.exit, prompts, run.stdout, want)
		}
	}
	refused(t, "is not connected", "mail", "inbox")
	refused(t, "is not connected", "mail", "send", "--to", "seat", "--subject", "Review", "--body", "Please review")

	w = w.connected(t, ctx)
	for name, args := range map[string][]string{
		"send":  {"mail", "send", "--to", "seat", "--subject", "Review", "--body", "Please review", "--e2ee"},
		"reply": {"mail", "reply", "m1", "--body", "Thanks", "--e2ee"},
	} {
		t.Run("an encrypted "+name, func(t *testing.T) {
			refused(t, `"code":"e2ee_unavailable"`, args...)
		})
	}
	if got := w.agentRun(t, "mail", "inbox", "--show-all").inbox(t); len(got.Messages) != 0 {
		t.Fatalf("a refused send reached the agent: %+v", got.Messages)
	}
}

// A person's inbox page that has more continues as the same person: the
// continuation repeats their selectors with the page's own flags.
func TestPersonInboxContinuesAsThePerson(t *testing.T) {
	page := &awid.InboxResponse{
		Messages:   []awid.InboxMessage{{MessageID: "m1", FromAlias: "seat", Subject: "Review", Body: "Reviewed"}},
		HasMore:    true,
		NextCursor: "c2",
	}
	got := formatMailInbox(page, inboxContinuation{mailSelection: mailSelection{human: "did:aw:person", humanDomain: "person.example"}, showAll: true, limit: 1})
	want := "Continue with: aweb mail inbox --human did:aw:person --human-domain person.example --show-all --limit 1 --cursor c2\n"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("inbox page ends %q, want %q", got, want)
	}
}

// People are reached by mail. The service classifies the person connected
// here as an authoritative human: an agent's chat to them, in both new-send
// forms, is refused with recipient_human_mail_only and the mail command to
// use. That the refusal has no effects is the service's own test
// (server/tests/test_human_chat_policy.py). The person has no chat here, so
// the chat commands take no person selectors.
func TestChatToAPersonIsRefusedForMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	t.Chdir(canonicalDir(t))
	for _, args := range [][]string{
		{"chat", "send-and-leave", "person", "hello"},
		{"chat", "send-and-wait", "person", "hello", "--wait", "1"},
	} {
		run := w.agentRun(t, args...)
		refusal := run.refusal(t)
		if run.exit != 2 || refusal["code"] != recipientHumanMailOnly || !strings.Contains(fmt.Sprint(refusal["message"]), "aweb mail send --to person") {
			t.Fatalf("%v: exit %d, refusal %v; want recipient_human_mail_only naming mail", args, run.exit, refusal)
		}
	}
	_, person := seatBindingTestDIDKey(t)
	for _, args := range [][]string{{"chat", "pending"}, {"chat", "send-and-leave", "seat", "hello"}, {"chat", "history"}} {
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append(args, "--human", person, "--human-domain", "person.example", "--json"), &stdout, &stderr); exit == 0 || !strings.Contains(stdout.String()+stderr.String(), "unknown flag: --human") {
			t.Fatalf("%v --human: exit %d, %s %s; want an unknown flag", args, exit, stdout.String(), stderr.String())
		}
	}
}

// invalidUntilRenewed offers the person's statement with its signature
// replaced, which the service cannot accept, until the client renews it;
// then the person's own source.
type invalidUntilRenewed struct {
	source  *teamStandingSource
	renewed bool
}

func (s *invalidUntilRenewed) Statements(ctx context.Context) ([]json.RawMessage, error) {
	statements, err := s.source.Statements(ctx)
	if err != nil || s.renewed {
		return statements, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(statements[0], &fields); err != nil {
		return nil, err
	}
	fields["signature"] = json.RawMessage(`"` + strings.Repeat("A", 86) + `"`)
	tampered, err := json.Marshal(fields)
	return []json.RawMessage{tampered}, err
}

func (s *invalidUntilRenewed) Renew() {
	s.renewed = true
	s.source.Renew()
}

// The service requires member standing on every ordinary team request, and
// the person's requests carry it: the statement is acquired from the
// person's registry through their one signing session, once for the
// command, and an unusable one is renewed through the same session after
// the service's refusal. Without a statement the service refuses the
// person's request standing_required. The statement is kept with the
// person's membership for their next commands.
func TestPersonRequestsCarryTheirMemberStanding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	fetch := "fetch team certificate " + w.op.domain + "/crew " + w.certificateID
	read := func(t *testing.T, c messaging) error {
		t.Helper()
		return c.Do(ctx, http.MethodGet, "/v1/workspaces/team", nil, nil)
	}

	prompts := 0
	var shown bytes.Buffer
	c, err := personMessaging(ctx, w.atTerminal(&prompts, &shown), "", "read the team")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ {
		if err := read(t, c); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
	if fetches := strings.Count(shown.String(), fetch); prompts != 1 || fetches != 1 {
		t.Fatalf("prompts %d, standing fetches %d; want one unlock and one statement for the command:\n%s", prompts, fetches, shown.String())
	}

	t.Run("an unusable statement is renewed through the person's session", func(t *testing.T) {
		c.SetMemberStandingSource(&invalidUntilRenewed{source: c.standing})
		before := strings.Count(shown.String(), fetch)
		if err := read(t, c); err != nil {
			t.Fatalf("renewed request: %v", err)
		}
		if fetches := strings.Count(shown.String(), fetch) - before; prompts != 1 || fetches != 1 {
			t.Fatalf("prompts %d, renewing fetches %d; want the same unlock and one new statement", prompts, fetches)
		}
	})

	t.Run("a request without a statement is refused", func(t *testing.T) {
		c.SetMemberStandingSource(nil)
		err := read(t, c)
		if status, ok := awid.HTTPStatusCode(err); !ok || status != http.StatusUnauthorized || !strings.Contains(err.Error(), "member standing statement") {
			t.Fatalf("no statement: %v, want 401 standing_required", err)
		}
	})

	// The statement is kept with the person's membership, as a home keeps
	// its own. So the person's next command within the statement's life asks
	// the registry nothing, and a kept statement that does not verify is
	// fetched again, through that command's session, and kept.
	next := func(t *testing.T, operation string) int {
		t.Helper()
		before := strings.Count(shown.String(), fetch)
		c, err := personMessaging(ctx, w.atTerminal(&prompts, &shown), "", operation)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := read(t, c); err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
		return strings.Count(shown.String(), fetch) - before
	}
	kept := func(t *testing.T) (*awconfig.TeamState, *awid.CachedMemberStanding) {
		t.Helper()
		state, err := awconfig.LoadTeamStateFromIdentityHome(w.recordDir(t))
		if err != nil {
			t.Fatal(err)
		}
		membership := state.Membership(w.op.teamID)
		if membership == nil || membership.Standing == nil {
			t.Fatalf("no statement is kept with the person's membership: %+v", membership)
		}
		return state, membership.Standing
	}
	t.Run("the person's next command presents the kept statement", func(t *testing.T) {
		if fetches := next(t, "read the team again"); fetches != 0 {
			t.Fatalf("the next command fetched %d statements; want the kept one", fetches)
		}
	})
	t.Run("a kept statement that does not verify is fetched again and kept", func(t *testing.T) {
		state, standing := kept(t)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(standing.Statement), &fields); err != nil {
			t.Fatal(err)
		}
		fields["signature"] = json.RawMessage(`"` + strings.Repeat("A", 86) + `"`)
		tampered, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		standing.Statement = string(tampered)
		if err := awconfig.SaveTeamStateToIdentityHome(w.recordDir(t), state); err != nil {
			t.Fatal(err)
		}
		if fetches := next(t, "read the team with a statement that does not verify"); fetches != 1 {
			t.Fatalf("a kept statement that does not verify: %d fetches, want 1", fetches)
		}
		if _, standing := kept(t); standing.Statement == string(tampered) {
			t.Fatal("the fetched statement did not replace the one that does not verify")
		}
		if fetches := next(t, "read the team after the renewal"); fetches != 0 {
			t.Fatalf("after the renewal the next command fetched %d statements; want the kept one", fetches)
		}
	})
	t.Run("a kept statement serves until its last minute", func(t *testing.T) {
		registry := newKey(t)
		for _, c := range []struct {
			name    string
			left    time.Duration
			fetches int
		}{
			{"with ten minutes left", 10 * time.Minute, 0},
			{"in its last minute", 30 * time.Second, 1},
			{"run out", -time.Second, 1},
		} {
			state, standing := kept(t)
			var fields map[string]string
			if err := json.Unmarshal([]byte(standing.Statement), &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, "signature")
			fields["expires_at"] = time.Now().Add(c.left).UTC().Format("2006-01-02T15:04:05Z")
			canonical, err := awid.CanonicalJSONValue(fields)
			if err != nil {
				t.Fatal(err)
			}
			fields["signature"] = signaturewire.SignURL(registry, []byte("aweb.member-standing/1\n"+canonical))
			statement, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			// Only its time differs from one that serves: it verifies for the
			// key that is kept with it.
			standing.Statement, standing.RegistryKey = string(statement), didOf(registry)
			if err := awconfig.SaveTeamStateToIdentityHome(w.recordDir(t), state); err != nil {
				t.Fatal(err)
			}
			before := strings.Count(shown.String(), fetch)
			command, err := personMessaging(ctx, w.atTerminal(&prompts, &shown), "", "read the team with a statement "+c.name)
			if err != nil {
				t.Fatal(err)
			}
			statements, err := command.standing.Statements(ctx)
			command.Close()
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			fetches := strings.Count(shown.String(), fetch) - before
			if presented := string(statements[0]) == string(statement); fetches != c.fetches || presented != (c.fetches == 0) {
				t.Errorf("%s: %d fetches, want %d; the kept statement was presented: %t", c.name, fetches, c.fetches, presented)
			}
		}
	})
	t.Run("a command that finds the person's record locked keeps nothing, and works", func(t *testing.T) {
		state, _ := kept(t)
		state.Membership(w.op.teamID).Standing = nil
		if err := awconfig.SaveTeamStateToIdentityHome(w.recordDir(t), state); err != nil {
			t.Fatal(err)
		}
		if err := personmembership.Lock(w.recordDir(t), func() error {
			if fetches := next(t, "read the team while another command holds the record"); fetches != 1 {
				t.Errorf("under another's lock: %d fetches, want 1", fetches)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(w.recordDir(t))
		if err != nil {
			t.Fatal(err)
		}
		if standing := state.Membership(w.op.teamID).Standing; standing != nil {
			t.Fatalf("a statement was kept under another's lock: %+v", standing)
		}
		if fetches := next(t, "read the team after the lock"); fetches != 1 {
			t.Fatalf("after the lock: %d fetches, want 1", fetches)
		}
	})
	t.Run("a statement is not kept with another certificate of the membership", func(t *testing.T) {
		state, standing := kept(t)
		membership := state.Membership(w.op.teamID)
		certificate, err := personmembership.Certificate(w.recordDir(t), membership)
		if err != nil {
			t.Fatal(err)
		}
		path, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: w.recordDir(t)}, membership.CertPath)
		if err != nil {
			t.Fatal(err)
		}
		save := func(certificate *awid.TeamCertificate, standing *awid.CachedMemberStanding) {
			t.Helper()
			membership.Standing = standing
			if err := errors.Join(awid.SaveTeamCertificate(path, certificate), awconfig.SaveTeamStateToIdentityHome(w.recordDir(t), state)); err != nil {
				t.Fatal(err)
			}
		}
		// The same membership, issued again while the statement was read.
		again, err := awid.SignTeamCertificate(w.op.teamKey(t), awid.TeamCertificateFields{
			Team: certificate.Team, Alias: certificate.Alias, MemberDIDAW: certificate.MemberDIDAW, MemberDIDKey: certificate.MemberDIDKey,
			MemberAddress: certificate.MemberAddress, IdentityScope: certificate.IdentityScope,
		})
		if err != nil {
			t.Fatal(err)
		}
		save(again, nil)
		if err := personmembership.KeepStanding(w.recordDir(t), w.op.teamID, membership.RegistryURL, certificate, standing); err == nil {
			t.Error("a statement of one certificate was kept with another")
		}
		written, err := awconfig.LoadTeamStateFromIdentityHome(w.recordDir(t))
		if err != nil {
			t.Fatal(err)
		}
		if standing := written.Membership(w.op.teamID).Standing; standing != nil {
			t.Errorf("the certificate issued again has the other's statement: %+v", standing)
		}
		save(certificate, standing)
	})
	t.Run("a statement is not kept with a membership of another registry", func(t *testing.T) {
		state, standing := kept(t)
		membership := state.Membership(w.op.teamID)
		registry := membership.RegistryURL
		certificate, err := personmembership.Certificate(w.recordDir(t), membership)
		if err != nil {
			t.Fatal(err)
		}
		membership.RegistryURL, membership.Standing = "https://registry.example", nil
		if err := awconfig.SaveTeamStateToIdentityHome(w.recordDir(t), state); err != nil {
			t.Fatal(err)
		}
		if err := personmembership.KeepStanding(w.recordDir(t), w.op.teamID, registry, certificate, standing); err == nil {
			t.Error("a statement of one registry was kept with a membership of another")
		}
		state, err = awconfig.LoadTeamStateFromIdentityHome(w.recordDir(t))
		if err != nil {
			t.Fatal(err)
		}
		if standing := state.Membership(w.op.teamID).Standing; standing != nil {
			t.Errorf("the membership of another registry has a statement: %+v", standing)
		}
	})
}
