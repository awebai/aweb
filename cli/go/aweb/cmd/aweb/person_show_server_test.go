package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A hosted sign-in person who is a member of a team reads that team's
// server record as its member, through their selected custody with no
// terminal: the record the team's registry holds, verified under the team's
// current key, with the registry it was read at.
func TestPersonReadsTheirTeamsServerRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection := signInHostedFounder(t, ctx, w)
	adminID := awid.BuildTeamID(w.domain, "admin")

	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: selection.ID, HumanDomain: selection.Domain, Team: adminID, Name: "alice"},
		resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("the founding admits the person: %v", err)
	}
	if _, err := executeTeamJoin(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), invited.Invitation, resolver); err != nil {
		t.Fatalf("the person joins %s: %v", adminID, err)
	}
	service := newHostedService(t)
	published, err := setTeamServer(ctx, "admin", w.domain, service.base, resolver, founderTeamAuthority(w.home, resolver))
	if err != nil {
		t.Fatalf("publish the admin team's service: %v", err)
	}

	out, err := executePersonTeamShowServer(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), "admin", w.domain, resolver)
	if err != nil {
		t.Fatalf("the person reads %s's server record: %v", adminID, err)
	}
	if out.Status != "verified" || out.TeamID != adminID || out.ServerURL != service.base || out.TeamDIDKey != published.TeamDIDKey || out.RegistryURL != w.pin {
		t.Fatalf("show-server as the person: %+v; want verified %s at %s under %s, read at %s", out, adminID, service.base, published.TeamDIDKey, w.pin)
	}
	if service.sent() != 0 {
		t.Fatalf("the service was sent %d requests; the record is the registry's", service.sent())
	}

	// They read who is in it, which is private, the same way; nobody
	// reads it unsigned.
	listed, err := executePersonTeamMembers(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), adminID, "", false, resolver)
	if err != nil {
		t.Fatalf("the person lists %s's members: %v", adminID, err)
	}
	names := []string{}
	for _, member := range listed.Members {
		names = append(names, member.Alias+" "+member.Kind)
	}
	if listed.TeamID != adminID || len(names) != 2 || !slices.Contains(names, "alice human") {
		t.Fatalf("%s's members are %v; want its founder and alice", listed.TeamID, names)
	}
	// A start reads it too, to give its agent a name of its own, and needs
	// nobody at a terminal: it may be an agent's, or the desktop app's.
	if taken := namesAStartReads(t, ctx, w, adminID, selection); !slices.Contains(taken, "alice") || len(taken) != 2 {
		t.Fatalf("a start reads the names %v in %s; want its founder's and alice", taken, adminID)
	}
	domain, name, err := awid.ParseTeamID(adminID)
	if err != nil {
		t.Fatal(err)
	}
	anonymous := awid.NewAWIDRegistryClient(nil, resolver)
	if err := anonymous.Resolver.TrustRegistryOrigin(w.pin); err != nil {
		t.Fatal(err)
	}
	if _, err := anonymous.ListCertificates(ctx, w.pin, domain, name, true, nil); !awid.IsTeamPrivateError(err) {
		t.Fatalf("an unsigned read of %s's members: %v; want it refused as private", adminID, err)
	}

	// A seat binding with no reader home reads the same record as its
	// bound person, through the selected custody, and holds it to the
	// bound registry and service base.
	// It is a member read only: the person's record and sign-in are left
	// byte-identical.
	bound := seatBindingTeam{ID: adminID, Namespace: w.domain, Name: "admin", RegistryURL: w.pin, Admission: "hosted",
		ReaderPerson: selection.ID, ReaderDomain: selection.Domain, ServiceOrigin: service.base, APIBase: service.base}
	record, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	recordBefore, signInBefore := treeOf(t, record), treeOf(t, selection.Home)
	facts, err := checkSeatBindingTeam(ctx, bound, resolver)
	if err != nil {
		t.Fatalf("the binding's team read as its person: %v", err)
	}
	if !facts.Verified || facts.ID != adminID || facts.RegistryURL != w.pin || facts.APIBase != service.base || facts.TeamDIDKey != published.TeamDIDKey {
		t.Fatalf("team facts %+v", facts)
	}
	if service.sent() != 0 {
		t.Fatalf("the service was sent %d requests by the binding's read", service.sent())
	}
	if !reflect.DeepEqual(treeOf(t, record), recordBefore) || !reflect.DeepEqual(treeOf(t, selection.Home), signInBefore) {
		t.Fatal("the binding's read changed the person's record or sign-in")
	}

	t.Run("a team the person is not a member of", func(t *testing.T) {
		other := bound
		other.Name, other.ID = "crew", awid.BuildTeamID(w.domain, "crew")
		_, err := checkSeatBindingTeam(ctx, other, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})
	t.Run("a namespace whose _awid record no longer allows the membership's registry", func(t *testing.T) {
		name := awid.AWIDTXTName(w.domain)
		published, err := resolver.LookupTXT(ctx, name)
		if err != nil || len(published) != 1 || !strings.Contains(published[0], w.pin) {
			t.Fatalf("the namespace's _awid record %q (%v) does not name %s", published, err, w.pin)
		}
		moved := overriddenTXT{TXTResolver: resolver, name: name, value: strings.Replace(published[0], w.pin, "https://registry.elsewhere.example", 1)}
		_, err = checkSeatBindingTeam(ctx, bound, moved)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})
}

// overriddenTXT answers name with value and every other lookup as its
// resolver does.
type overriddenTXT struct {
	awid.TXTResolver
	name, value string
}

func (r overriddenTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if name == r.name {
		return []string{r.value}, nil
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// namesAStartReads is what the framework's namesIn reads for a start in
// teamID as the selected person, run by an agent, with no terminal.
func namesAStartReads(t *testing.T, ctx context.Context, w foundedWorld, teamID string, selection personlocal.Selection) []string {
	t.Helper()
	pair := fixtureFrameworkPair(t)
	node := exec.CommandContext(ctx, "node", "--input-type=module", "-e",
		`const { namesIn } = await import(process.argv[1]);
console.log(JSON.stringify(namesIn(process.argv[2], { did_aw: process.argv[3], domain: process.argv[4] })));`,
		"file://"+filepath.Join(pair, "framework", "lib", "seat-settings.mjs"), teamID, selection.ID, selection.Domain)
	node.Env = append(os.Environ(), clientZoneEnv+"="+w.stack.zoneAddress(), "CLAUDECODE=1", standinghome.EnvVar+"="+pair)
	node.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stderr bytes.Buffer
	node.Stderr = &stderr
	answer, err := node.Output()
	if err != nil {
		t.Fatalf("read the names as a start does: %v\n%s", err, stderr.String())
	}
	var names []string
	if err := json.Unmarshal(answer, &names); err != nil {
		t.Fatalf("the names a start reads: %v\n%s", err, answer)
	}
	return names
}

// The framework runs the aweb beside it: here, this test binary. Its
// launcher, CLI and catalog are there too, so that it runs as the pair does.
func fixtureFrameworkPair(t *testing.T) string {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pair := canonicalDir(t)
	framework := filepath.Join(pair, "framework")
	// lib/programs.mjs loads the messaging capability's own modules.
	messaging := filepath.Join("oats-package", "capabilities", "aweb-messaging")
	for _, dir := range []string{"lib", "bin", filepath.Join(messaging, "lib"), filepath.Join(messaging, "bin")} {
		if err := os.CopyFS(filepath.Join(framework, dir), os.DirFS("../../../../../framework/"+dir)); err != nil {
			t.Fatal(err)
		}
	}
	// The kernel reads the schemas of docs/, and nothing else there.
	schemas, err := filepath.Glob("../../../../../framework/docs/*.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(framework, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range append(schemas, "../../../../../framework/package.json", "../../../../../framework/package-catalog.json", "../../../../../framework/"+frameworkbundle.LauncherName) {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(framework, filepath.Base(name))
		if strings.HasSuffix(name, ".schema.json") {
			target = filepath.Join(framework, "docs", filepath.Base(name))
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	for target, link := range map[string]string{
		filepath.Join(source, "node_modules"): filepath.Join(framework, "node_modules"),
		filepath.Join(source, "packages"):     filepath.Join(framework, "packages"),
		binary:                                filepath.Join(pair, "aweb"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	return pair
}
