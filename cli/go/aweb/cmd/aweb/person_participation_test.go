package main

import (
	"bytes"
	"context"
	"errors"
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
	op := newServiceOperator(t, ctx)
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

// The install's command line selects the person by both selectors and no
// home: a partial or empty selection, an explicit --identity-home and an
// ambient home variable, the standing client's or aw's, are refused as usage
// before anything is read.
func TestPersonInstallSelectorGuards(t *testing.T) {
	decoy := filepath.Join(canonicalDir(t), "decoy")
	if err := standinghome.WriteMarker(decoy); err != nil {
		t.Fatal(err)
	}
	before := treeOf(t, decoy)
	_, person := seatBindingTestDIDKey(t)
	operands := []string{"id", "team", "fetch-cert", "--team", "crew", "--namespace", "new.example", "--cert-id", "c1"}
	selected := []string{"--human", person, "--human-domain", "person.example"}
	for name, c := range map[string]struct {
		extra   []string
		ambient string
		refuse  string
	}{
		"empty person selectors":   {[]string{"--human", "", "--human-domain", ""}, "", "--human and --human-domain are both required"},
		"--human alone":            {[]string{"--human", person}, "", "--human and --human-domain are both required"},
		"--human-domain alone":     {[]string{"--human-domain", "person.example"}, "", "--human and --human-domain are both required"},
		"an explicit home":         {append(append([]string{}, selected...), "--identity-home", decoy), "", personHomeConflict},
		"an ambient standing home": {selected, standinghome.EnvVar, personHomeConflict},
		"an ambient aw home":       {selected, "AWEB_IDENTITY_HOME", personHomeConflict},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(standinghome.EnvVar, "")
			t.Setenv("AWEB_IDENTITY_HOME", "")
			if c.ambient != "" {
				t.Setenv(c.ambient, decoy)
			}
			var stdout, stderr bytes.Buffer
			exit := runCLI(append(append(append([]string{}, operands...), c.extra...), "--json"), &stdout, &stderr)
			if exit != 2 || !strings.Contains(stdout.String(), `"code":"error"`) || !strings.Contains(stdout.String(), c.refuse) {
				t.Fatalf("exit %d, stdout %s, stderr %s; want a usage refusal saying %q", exit, stdout.String(), stderr.String(), c.refuse)
			}
		})
	}
	if !reflect.DeepEqual(treeOf(t, decoy), before) {
		t.Fatal("the install guards changed the standing home")
	}
}
