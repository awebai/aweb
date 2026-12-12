//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/creack/pty"
)

func TestOwnDomainPermanentAgentSetupLauncher(t *testing.T) {
	script, err := filepath.Abs("../../../../../scripts/apply-own-domain-permanent-agent.py")
	if err != nil {
		t.Fatal(err)
	}
	receipts := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", receipts.receipts)
	org, controller, teamID := prepareOwnDomainPermanentTeam(t)
	ctx, resolver, registry := t.Context(), org.stack.TXTResolver(), org.client(t)
	founderUserHome := os.Getenv("HOME")
	other, _ := selectedFounder(t, org.foundedWorld)
	otherDir, err := awconfig.HumanRecordDir(other.Domain, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	otherCertificate, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(otherDir, teamID)
	if err != nil {
		t.Fatal(err)
	}

	// Found the separate owner context at its existing, verified issuer so
	// the real subprocess can sign through retained custody with no test keychain.
	ownerUserHome := canonicalDir(t)
	t.Setenv("HOME", ownerUserHome)
	issuer := org.person.Domain
	root := controllerFixtureHome(t, issuer, org.pin, org.person.NamespaceKey)
	controllerKey, err := standinghome.ControllerKeyPath(root.Root, issuer)
	if err != nil {
		t.Fatal(err)
	}
	options := orgcreate.Options{Domain: issuer, Name: "owner-org", Directory: canonicalDir(t), Registry: org.pin,
		ControllerKey: controllerKey, Resolver: resolver, Client: registry}
	if _, err := orgcreate.Prepare(options); err != nil {
		t.Fatal(err)
	}
	if _, err := orgcreate.Create(ctx, options); err != nil {
		t.Fatal(err)
	}
	owner, err := personlocal.Selected()
	if err != nil || owner.Domain != issuer {
		t.Fatalf("selected disposable owner: %v", err)
	}
	person := issuerSelection{Person: &personSelection{ID: owner.ID, Domain: issuer, Show: &bytes.Buffer{}}}
	person.Person.Terminal = func() error { return nil }
	person.Person.Confirm = func(string) (bool, error) { return true, nil }
	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: owner.ID, HumanDomain: issuer, Team: teamID, Name: "owner"},
		resolver, founderTeamController(org.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	agent, created, member := admitOwnDomainPermanentResident(t, org, controller, teamID, person)
	retained := &personSelection{ID: owner.ID, Domain: issuer, Show: &bytes.Buffer{}, Terminal: func() error {
		t.Fatal("retained-person export attempted to open an interactive fallback")
		return nil
	}}
	if _, err := bindPersonExportSelection(retained); err != nil {
		t.Fatal(err)
	}
	signedBefore := len(receipts.since(t, 0))
	writes := 0
	switching := &switchOwnerOnIssuerLookup{TXTResolver: resolver, switchOwner: func() {
		if err := personlocal.Choose(other); err != nil {
			t.Fatal(err)
		}
	}}
	_, err = executeTeamExportCert(ctx, retained, org.domain, "crew", invited.CertificateID, org.pin,
		filepath.Join(canonicalDir(t), "switched-owner.json"), switching, func(string, []byte) error {
			writes++
			return nil
		})
	if err == nil || switching.switchOwner != nil || writes != 0 ||
		slices.ContainsFunc(receipts.since(t, signedBefore), func(request string) bool { return strings.Contains(request, "/certificates/") }) {
		t.Fatalf("owner switch before signing reached the registry or writer: %v, writes %d", err, writes)
	}
	if err := personlocal.Choose(owner); err != nil {
		t.Fatal(err)
	}
	request, err := checkMembershipRequest(org.domain, "crew", invited.CertificateID, org.pin)
	if err != nil {
		t.Fatal(err)
	}
	signedBefore = len(receipts.since(t, 0))
	fetched, err := fetchPersonCertificate(ctx, retained, request, "read before switching the selected owner", resolver)
	if err != nil || !slices.ContainsFunc(receipts.since(t, signedBefore), func(request string) bool {
		return strings.HasPrefix(request, "GET ") && strings.Contains(request, "/certificates/")
	}) {
		t.Fatalf("the late switch control needs a successful signed registry read: %v", err)
	}
	if err := personlocal.Choose(other); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(canonicalDir(t), "late-switch.json")
	_, err = writePersonMembershipHandback(retained, request, fetched, path, func(string, []byte) error {
		writes++
		return nil
	})
	if err == nil || writes != 0 {
		t.Fatalf("a switch after the signed read reached the writer: %v, writes %d", err, writes)
	}
	requireNoFile(t, path)
	if err := personlocal.Choose(owner); err != nil {
		t.Fatal(err)
	}
	before := org.published(t)
	recordTeams(before)["admin:"+org.domain]["machine_ids"] = []any{"remove-me"}
	if err := orgcreate.Apply(ctx, org.home, org.domain, registry, before, nil); err != nil {
		t.Fatal(err)
	}
	org.define(t, "  admin: {}\n  main: {}\n  crew: {souls: [s], permanent-agents: {keeper: {soul: s, owner: "+owner.ID+"}}}\n")

	framework, err := foregroundFramework()
	if err != nil {
		t.Fatal(err)
	}
	frameworkData, err := json.Marshal(framework)
	if err != nil {
		t.Fatal(err)
	}
	bin := canonicalDir(t)
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(testBinary, filepath.Join(bin, "aweb")); err != nil {
		t.Fatal(err)
	}
	temp := canonicalDir(t)
	pidFile := filepath.Join(canonicalDir(t), "apply-pid")
	run := func(home string, answer byte, atConfirmation func(), changed ...func([]string)) (string, error) {
		t.Helper()
		runContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		args := []string{script, org.domain, "crew", owner.ID, issuer,
			invited.CertificateID, agent.Root, created.DIDAW, member.CertificateID, org.home}
		for _, change := range changed {
			change(args)
		}
		command := exec.CommandContext(runContext, "python3", args...)
		command.Env = append(callerEnvironment(),
			"HOME="+home, "USERPROFILE="+home, "TMPDIR="+temp, "PATH="+bin+":"+os.Getenv("PATH"),
			"AWID_REGISTRY_URL="+org.pin, clientZoneEnv+"="+org.stack.zoneAddress(), "AWEB_TEST_CLIENT_FRAMEWORK="+string(frameworkData),
			"AWEB_TEST_CONTROLLER_PID_FILE="+pidFile)
		for _, marker := range agentRuntimeMarkers {
			command.Env = append(command.Env, marker+"=")
		}
		if answer == 0 {
			out, err := command.CombinedOutput()
			return string(out), err
		}
		terminal, err := pty.Start(command)
		if err != nil {
			t.Fatal(err)
		}
		defer terminal.Close()
		stop := context.AfterFunc(runContext, func() { _ = terminal.Close() })
		defer stop()
		var out bytes.Buffer
		sent := false
		buf := make([]byte, 4096)
		for {
			n, readErr := terminal.Read(buf)
			out.Write(buf[:n])
			if !sent && strings.Contains(out.String(), "Apply it? [y/N] ") {
				sent = true
				if atConfirmation != nil {
					atConfirmation()
				}
				if answer == 15 {
					if err := command.Process.Signal(syscall.SIGTERM); err != nil {
						t.Fatal(err)
					}
				} else {
					response := []byte{answer}
					if answer != 3 {
						response = append(response, '\n')
					}
					if _, err := terminal.Write(response); err != nil {
						t.Fatal(err)
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		err = command.Wait()
		if !sent {
			t.Fatalf("the controller never asked for terminal confirmation: %s (%v)", out.String(), err)
		}
		return out.String(), err
	}
	assertClean := func(record map[string]any) {
		t.Helper()
		if !reflect.DeepEqual(record, org.published(t)) {
			t.Fatal("the launcher unexpectedly changed the signed organization record")
		}
		files, err := filepath.Glob(filepath.Join(temp, "aweb-permanent-apply.*"))
		if err != nil || len(files) != 0 {
			t.Fatalf("the launcher retained temporary evidence: %d directories (%v)", len(files), err)
		}
	}
	requestCount := len(receipts.since(t, 0))
	if out, err := run(founderUserHome, 0, nil, func(args []string) { args[5] = otherCertificate.CertificateID }); err == nil || strings.Contains(out, "Applied.") {
		t.Fatalf("a switched owner selection reached publication: %q (%v)", out, err)
	}
	asked := receipts.since(t, requestCount)
	if slices.ContainsFunc(asked, func(request string) bool { return strings.Contains(request, "/certificates/") }) {
		t.Fatal("switched selection made a certificate request")
	}
	assertClean(before)
	for _, index := range []int{5, 9} {
		requestCount = len(receipts.since(t, 0))
		if out, err := run(ownerUserHome, 0, nil, func(args []string) { args[index] = " " }); err == nil || !strings.Contains(out, "nonblank") {
			t.Fatalf("blank required selector %d did not refuse: %q (%v)", index, out, err)
		}
		if asked := receipts.since(t, requestCount); len(asked) != 0 {
			t.Fatal("blank required selector made a registry request")
		}
		assertClean(before)
	}
	if out, err := run(ownerUserHome, 15, func() {
		scratch, err := filepath.Glob(filepath.Join(temp, "aweb-permanent-apply.*"))
		if err != nil || len(scratch) != 1 {
			t.Fatal("the launcher did not create one private scratch directory")
		}
		if err := os.WriteFile(filepath.Join(scratch[0], ".tmp.disposable-test"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}); err == nil {
		t.Fatalf("launcher-only TERM succeeded: %q", out)
	}
	controllerPID, err := strconv.Atoi(string(mustRead(t, pidFile)))
	if err != nil || !errors.Is(syscall.Kill(controllerPID, 0), syscall.ESRCH) {
		t.Fatal("controller child survived launcher-only TERM")
	}
	assertClean(before)
	if out, err := run(ownerUserHome, 'n', nil); err == nil || !strings.Contains(out, "Nothing was applied") {
		t.Fatalf("declined removal: %q (%v)", out, err)
	}
	assertClean(before)
	if out, err := run(ownerUserHome, 3, nil); err == nil {
		t.Fatalf("interrupted apply succeeded: %q", out)
	}
	assertClean(before)
	if out, err := run(ownerUserHome, 'y', nil); err != nil || !strings.Contains(out, "Applied.") {
		t.Fatalf("fresh authorized retry: %q (%v)", out, err)
	}
	applied, err := readOrgRecord(ctx, resolver, org.domain)
	if err != nil || !reflect.DeepEqual(recordTeams(applied.current)[teamID]["permanent_agents"],
		[]any{map[string]any{"did_aw": created.DIDAW, "owner_did_aw": owner.ID}}) {
		t.Fatalf("independent signed readback did not contain the exact configuration: %v", err)
	}
	assertClean(applied.current)
	if out, err := run(ownerUserHome, 0, nil); err != nil || !strings.Contains(out, nothingToApply) ||
		strings.Contains(out, "team membership (unverified)") {
		t.Fatalf("unchanged repeat with verified evidence: %q (%v)", out, err)
	}
	assertClean(applied.current)

	restored := org.published(t)
	recordTeams(restored)["admin:"+org.domain]["machine_ids"] = []any{"remove-me"}
	if err := orgcreate.Apply(ctx, org.home, org.domain, registry, restored, nil); err != nil {
		t.Fatal(err)
	}
	if out, err := run(ownerUserHome, 'y', func() {
		authority, err := orgcreate.OpenFounderTeamAuthority(org.home, teamID)
		if err != nil {
			t.Fatal(err)
		}
		defer authority.Close()
		if err := registry.RevokeCertificate(ctx, org.pin, org.domain, "crew", member.CertificateID, authority.Key); err != nil {
			t.Fatal(err)
		}
	}); err == nil || !strings.Contains(out, "revoked") {
		t.Fatalf("evidence lost standing after export: %q (%v)", out, err)
	}
	assertClean(restored)
}

type switchOwnerOnIssuerLookup struct {
	awid.TXTResolver
	switchOwner func()
}

func (r *switchOwnerOnIssuerLookup) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if r.switchOwner != nil {
		r.switchOwner()
		r.switchOwner = nil
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}
