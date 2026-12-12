//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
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
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/creack/pty"
)

func TestOwnDomainPermanentAgentSetupLauncher(t *testing.T) {
	testOwnDomainPermanentAgentSetupLauncher(t, false, false, nil)
}

func TestOwnDomainDefaultFounderSetupLauncher(t *testing.T) {
	testOwnDomainPermanentAgentSetupLauncher(t, true, false, nil)
}

func TestOwnDomainFirstUseSetupAfterHostedLogin(t *testing.T) {
	testOwnDomainPermanentAgentSetupLauncher(t, true, true, nil)
}

func testOwnDomainPermanentAgentSetupLauncher(t *testing.T, defaultFounder, hostedFirst bool, handoff *permanentSetupHandoff) {
	t.Helper()
	script, err := filepath.Abs("../../../../../scripts/apply-own-domain-permanent-agent.py")
	if err != nil {
		t.Fatal(err)
	}
	receipts := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", receipts.receipts)
	var diagnosticPath string
	if handoff != nil && os.Getenv("AEGI3_POST_RUN_STATUS_DIAGNOSTIC") == "1" {
		diagnosticPath = filepath.Join(canonicalDir(t), "post-run-status.jsonl")
		t.Setenv("AW_COMMAND_POST_RUN_STATUS_DIAGNOSTIC", diagnosticPath)
	}
	var org foundedOrg
	var controller standinghome.Home
	var teamID string
	var prior personlocal.Selection
	if defaultFounder {
		// This disposable command runs as the human at the terminal.
		for _, marker := range agentRuntimeMarkers {
			t.Setenv(marker, "")
		}
		if hostedFirst {
			var fixtureEnv []string
			if handoff != nil {
				fixtureEnv = handoff.fixtureEnvironment()
			}
			org, prior = firstUseFoundingAfterHostedLogin(t, fixtureEnv...)
			org.createTeam(t, "crew")
			teamID = awid.BuildTeamID(org.domain, "crew")
		} else {
			org, teamID = prepareOwnDomainPermanentTeamService(t)
		}
	} else {
		org, controller, teamID = prepareOwnDomainPermanentTeam(t)
	}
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
	ownerUserHome, issuer := founderUserHome, org.person.Domain
	if hostedFirst {
		selectHostedSetupOwner(t, prior)
	} else {
		ownerUserHome = canonicalDir(t)
		t.Setenv("HOME", ownerUserHome)
		issuerKeys := filepath.Join(canonicalDir(t), "issuer-original")
		if err := os.Mkdir(issuerKeys, 0700); err != nil {
			t.Fatal(err)
		}
		controllerKey := filepath.Join(issuerKeys, "controller.key")
		if err := awid.SaveSigningKey(controllerKey, org.person.NamespaceKey); err != nil {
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
	}

	owner, err := personlocal.Selected()
	if err != nil || owner.Domain != issuer || (hostedFirst && owner != prior) {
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
	var agent standinghome.Home
	var created idCreateOutput
	var member teamAddMemberOutput
	if defaultFounder {
		oldResolver := net.DefaultResolver
		net.DefaultResolver = zoneResolver(org.stack.zoneAddress())
		t.Cleanup(func() { net.DefaultResolver = oldResolver })
		agent, created, member = admitOwnDomainPermanentResidentWithCreate(t, org, teamID, person, func(destination standinghome.Home) (idCreateOutput, error) {
			var out, diagnostic bytes.Buffer
			if exit := runCLI([]string{"--identity-home", destination.Root, "id", "create", "--domain", org.domain,
				"--name", "keeper", "--founder-home", org.home, "--json"}, &out, &diagnostic); exit != 0 {
				t.Fatalf("create through the original default founder custody: %s %s", out.String(), diagnostic.String())
			}
			var created idCreateOutput
			err := json.Unmarshal(out.Bytes(), &created)
			return created, err
		})
	} else {
		agent, created, member = admitOwnDomainPermanentResident(t, org, controller, teamID, person)
	}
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
	soul := "s"
	if handoff != nil {
		soul = handoff.soul
	}
	org.define(t, "  admin: {}\n  main: {}\n  crew: {souls: ["+soul+"], permanent-agents: {keeper: {soul: "+soul+", owner: "+owner.ID+"}}}\n")
	var definitionRevision string
	if hostedFirst {
		git := func(args ...string) string {
			t.Helper()
			options := []string{"-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"}
			out, err := exec.CommandContext(ctx, "git", append(options, args...)...).CombinedOutput()
			if err != nil {
				t.Fatalf("prepare the applied definition in Git: %s (%v)", out, err)
			}
			return strings.TrimSpace(string(out))
		}
		git("init", "-q")
		git("add", "aweb-org.yaml")
		git("commit", "-qm", "Declare the admitted resident")
		definitionRevision = git("rev-parse", "HEAD")
	}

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
	origin := strings.TrimSuffix(org.stack.ServerURL, "/api")
	assertDelivery := func() {
		t.Helper()
		namespace, _, err := registry.GetNamespaceAt(ctx, org.pin, org.domain)
		if err != nil || namespace.DefaultDeliveryOrigin != origin {
			t.Fatalf("default delivery readback: %v", err)
		}
		address, _, err := registry.GetNamespaceAddressAt(ctx, org.pin, org.domain, "keeper")
		if err != nil || address.Delivery == nil || address.Delivery.Origin != origin || address.Delivery.Source != "namespace" {
			t.Fatalf("resident did not inherit the exact configured origin: %v", err)
		}
	}
	if defaultFounder {
		namespace, _, err := registry.GetNamespaceAt(ctx, org.pin, org.domain)
		if err != nil || namespace.DefaultDeliveryOrigin != "" {
			t.Fatalf("the default founding should not set a namespace delivery origin: %v", err)
		}
		protection := filepath.Join(canonicalDir(t), "protected-export")
		if err := os.Mkdir(protection, 0700); err != nil {
			t.Fatal(err)
		}
		var export, exportDiagnostic bytes.Buffer
		artifact := filepath.Join(protection, "resident.json")
		if exit := runCLI([]string{"--identity-home", agent.Root, "id", "team", "fetch-cert", "--namespace", org.domain, "--team", "crew",
			"--cert-id", member.CertificateID, "--subject-id", created.DIDAW, "--export", artifact, "--json"}, &export, &exportDiagnostic); exit == 0 ||
			!strings.Contains(export.String()+exportDiagnostic.String(), "current address, subject key and delivery") {
			t.Fatalf("native resident export should refuse missing delivery: %q %q", export.String(), exportDiagnostic.String())
		}
		requireNoFile(t, artifact)
		if out, err := run(ownerUserHome, 0, nil); err == nil || strings.Contains(out, "Applied.") {
			t.Fatalf("missing delivery refused by the resident export: %q (%v)", out, err)
		}
		assertClean(before)
		var out, diagnostic bytes.Buffer
		if exit := runCLI([]string{"id", "namespace", "set-delivery-origin", "--domain", org.domain,
			"--origin", origin, "--founder-home", org.home, "--json"}, &out, &diagnostic); exit != 0 {
			t.Fatalf("explicit founder delivery command: %s %s", out.String(), diagnostic.String())
		}
		assertDelivery()
	}
	if hostedFirst {
		var out, diagnostics bytes.Buffer
		if exit := runCLI([]string{"auth", "select", "--founder-home", org.home, "--root-domain", org.domain, "--json"}, &out, &diagnostics); exit != 0 {
			t.Fatalf("switch to the founder for the negative owner control: %s %s", out.String(), diagnostics.String())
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
	if hostedFirst {
		selectHostedSetupOwner(t, prior)
	}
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
	if hostedFirst && applied.current["definition_commit"] != definitionRevision {
		t.Fatal("the signed applied record did not identify the exact committed declaration")
	}
	assertClean(applied.current)
	if out, err := run(ownerUserHome, 0, nil); err != nil || !strings.Contains(out, nothingToApply) ||
		strings.Contains(out, "team membership (unverified)") {
		t.Fatalf("unchanged repeat with verified evidence: %q (%v)", out, err)
	}
	assertClean(applied.current)
	assertDelivery()
	if handoff != nil {
		if diagnosticPath != "" {
			t.Log("AEGI3_STATUS_RESULT verified_apply_and_unchanged_repeat signed_record_equal=true delivery_equal=true")
		}
		handoff.consume(t, org, agent, fetched.cert, person.Person.Domain, receipts.receipts, definitionRevision)
		assertClean(applied.current)
		assertDelivery()
		// The first-use setup test exercises revocation on its own fresh lease.
		if diagnosticPath == "" {
			return
		}
	}

	restored := org.published(t)
	recordTeams(restored)["admin:"+org.domain]["machine_ids"] = []any{"remove-me"}
	if err := orgcreate.Apply(ctx, org.home, org.domain, registry, restored, nil); err != nil {
		t.Fatal(err)
	}
	var beforeSigned json.RawMessage
	markDiagnosticPhase := func(phase string) {
		if diagnosticPath != "" {
			if err := os.WriteFile(strings.TrimSuffix(diagnosticPath, ".jsonl")+".phase", []byte(phase), 0600); err != nil {
				t.Fatal("write the disposable diagnostic phase")
			}
		}
	}
	if diagnosticPath != "" {
		namespace, _, err := registry.GetNamespaceAt(ctx, org.pin, org.domain)
		if err != nil {
			t.Fatal("read the signed record before the diagnostic refusal")
		}
		beforeSigned = namespace.OrganisationRecord
		markDiagnosticPhase("before_approval")
	}
	out, err := run(ownerUserHome, 'y', func() {
		authority, err := orgcreate.OpenFounderTeamAuthority(org.home, teamID)
		if err != nil {
			t.Fatal(err)
		}
		defer authority.Close()
		if err := registry.RevokeCertificate(ctx, org.pin, org.domain, "crew", member.CertificateID, authority.Key); err != nil {
			t.Fatal(err)
		}
		markDiagnosticPhase("after_revocation")
	})
	if diagnosticPath != "" {
		assertClean(restored)
		namespace, _, readErr := registry.GetNamespaceAt(ctx, org.pin, org.domain)
		if readErr != nil || !bytes.Equal(beforeSigned, namespace.OrganisationRecord) {
			t.Fatal("diagnostic refusal changed the signed record")
		}
		assertDelivery()
		records, readErr := os.ReadFile(diagnosticPath)
		if readErr != nil || len(records) > 64*1024 {
			t.Fatal("read the bounded registry observations")
		}
		var ownerRetryAfter *int
		var observedIncompleteControl bool
		var observedOwnerRowControl string
		for _, row := range bytes.Split(bytes.TrimSpace(records), []byte("\n")) {
			var event struct {
				Lane              string
				Phase             string
				HTTP              int
				RetryAfterSeconds *int   `json:"retry_after_seconds"`
				IncompleteControl bool   `json:"incomplete_control"`
				OwnerRowControl   string `json:"owner_row_control"`
				Rows              int
				MissingRows       int `json:"missing_rows"`
			}
			if json.Unmarshal(row, &event) != nil || event.Lane == "namespace_write" {
				t.Fatal("diagnostic refusal attempted publication or produced invalid observation")
			}
			if event.Phase == "after_revocation" && event.Lane == "identity_status" && event.HTTP == 429 {
				ownerRetryAfter = event.RetryAfterSeconds
			}
			if event.IncompleteControl {
				observedIncompleteControl = true
			}
			if event.OwnerRowControl != "" {
				if event.HTTP != 200 || event.Rows != 0 ||
					(event.OwnerRowControl == "omitted" && event.MissingRows != 0) ||
					(event.OwnerRowControl == "missing" && event.MissingRows != 1) {
					t.Fatal("owner-row control did not reach the expected successful status shape")
				}
				observedOwnerRowControl = event.OwnerRowControl
			}
			t.Logf("AEGI3_STATUS_DIAG %s", row)
		}
		if rowControl := os.Getenv("AEGI3_POST_RUN_OWNER_ROW"); rowControl != "" {
			if observedOwnerRowControl != rowControl || err == nil ||
				!strings.Contains(out, "verify the declared owner") {
				t.Fatal("owner-row control did not reach owner verification")
			}
			if rowControl == "omitted" {
				if !strings.Contains(out, "The owner's current identity status is unavailable.") ||
					strings.Contains(out, "unregistered_identity") {
					t.Log("AEGI3_STATUS_RESULT owner_omission_misclassified signed_record_equal=true publication_attempts=0")
					t.Fatal("a silent omission must give the unavailable owner refusal")
				}
				t.Log("AEGI3_STATUS_RESULT owner_identity_unavailable signed_record_equal=true publication_attempts=0")
				return
			}
			if !strings.Contains(out, "The owner is unregistered at the verified issuer.") {
				t.Fatal("a checked missing entry must give the unregistered owner refusal")
			}
			t.Log("AEGI3_STATUS_RESULT owner_identity_explicitly_missing signed_record_equal=true publication_attempts=0")
			return
		}
		if os.Getenv("AEGI3_POST_RUN_STATUS_INCOMPLETE") == "1" {
			if !observedIncompleteControl || err == nil ||
				!strings.Contains(out, "verify the declared owner") {
				t.Fatal("incomplete success control did not reach owner verification")
			}
			if !strings.Contains(out, "The registry returned invalid identity status for the owner.") {
				t.Log("AEGI3_STATUS_RESULT incomplete_owner_status_misclassified signed_record_equal=true publication_attempts=0")
				t.Fatal("incomplete successful owner status was misclassified")
			}
			t.Log("AEGI3_STATUS_RESULT owner_identity_invalid_status signed_record_equal=true publication_attempts=0")
			return
		}
		switch {
		case err == nil:
			t.Fatal("diagnostic command did not refuse")
		case strings.Contains(out, "verify the declared owner") &&
			strings.Contains(out, "rate-limited the owner's current identity status read"):
			if ownerRetryAfter == nil || !strings.Contains(out, "Retry after "+strconv.Itoa(*ownerRetryAfter)+" seconds.") {
				t.Fatal("the owner refusal did not surface the exact observed Retry-After")
			}
			t.Log("AEGI3_STATUS_RESULT owner_identity_throttled retry_after_matches=true signed_record_equal=true publication_attempts=0")
		case strings.Contains(out, "verify the declared owner") &&
			strings.Contains(out, awid.ErrMalformedIDStatus.Error()):
			t.Log("AEGI3_STATUS_RESULT owner_identity_status_refusal signed_record_equal=true publication_attempts=0")
			if os.Getenv("AEGI3_REQUIRE_TYPED_OWNER_STATUS") == "1" {
				t.Fatal("the command replaced the fetch refusal with a malformed-status error")
			}
		case strings.Contains(out, "verify current membership") && strings.Contains(out, "revoked"):
			t.Log("AEGI3_STATUS_RESULT revoked_membership_refusal signed_record_equal=true publication_attempts=0")
		default:
			t.Fatal("diagnostic refused at an unclassified stage")
		}
		return
	}
	if err == nil || !strings.Contains(out, "revoked") {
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

func firstUseFoundingAfterHostedLogin(t *testing.T, fixtureEnv ...string) (foundedOrg, personlocal.Selection) {
	t.Helper()
	ctx := t.Context()
	useFramework(t, newOrgClient(t).framework)
	world, _, published, prepared := prepareFoundingWorld(t, ctx, "", fixtureEnv...)
	noHomeSelected(t)
	t.Chdir(world.directory)
	oldResolver := teamServiceResolver
	teamServiceResolver = world.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = oldResolver })

	login := hostedFounderLoginOptions(t, world)
	var out, diagnostic bytes.Buffer
	root := newRootCommand(&out, &diagnostic)
	root.SetIn(strings.NewReader("68195342\n"))
	root.SetArgs([]string{"auth", "login", login.Address, "--service", login.Origin, "--auth-home", login.Home, "--registry", login.Registry, "--json"})
	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatalf("disposable hosted login: %v %s", err, diagnostic.String())
	}
	prior, err := personlocal.Selected()
	if err != nil || prior.Kind != "hosted" || prior.Domain == world.domain || prior.ID == prepared.FounderID {
		t.Fatalf("the starting selected login is not the distinct hosted person: %v", err)
	}
	published.publish(t, ctx, prepared.DNS.Value)
	out.Reset()
	diagnostic.Reset()
	if exit := runCLI([]string{"org", "create", "--root-domain", world.domain, "acme", "--service", world.stack.ServerURL, "--json"}, &out, &diagnostic); exit != 0 {
		t.Fatalf("ordinary native founding after hosted login: %s %s", out.String(), diagnostic.String())
	}
	var founded orgcreate.Result
	if err := json.Unmarshal(out.Bytes(), &founded); err != nil || founded.Status != "created" || !founded.Connected {
		t.Fatalf("ordinary native founding did not connect: %v %s", err, out.String())
	}
	selected, err := personlocal.Selected()
	if err != nil || selected.Kind != "founder" || selected.ID != prepared.FounderID || selected.Domain != world.domain || selected.Home != world.home {
		t.Fatalf("founding did not automatically select its verified founder: %v", err)
	}
	out.Reset()
	diagnostic.Reset()
	if exit := runCLI([]string{"auth", "status", "--json"}, &out, &diagnostic); exit != 0 {
		t.Fatalf("read back automatically selected founder: %s %s", out.String(), diagnostic.String())
	}
	var status founderauth.IdentityResult
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status.Status != "registered" || status.ID != selected.ID || status.Domain != selected.Domain {
		t.Fatalf("current auth status does not match the new founder: %v %s", err, out.String())
	}
	return foundedOrg{world}, prior
}

func selectHostedSetupOwner(t *testing.T, owner personlocal.Selection) {
	t.Helper()
	var out, diagnostic bytes.Buffer
	if exit := runCLI([]string{"auth", "select", owner.Address, "--auth-home", owner.Home,
		"--service", owner.Origin, "--registry", owner.Registry, "--json"}, &out, &diagnostic); exit != 0 {
		t.Fatalf("select the actual hosted owner separately: %s %s", out.String(), diagnostic.String())
	}
	selected, err := personlocal.Selected()
	if err != nil || selected != owner {
		t.Fatalf("explicit owner selection did not preserve the original login: %v", err)
	}
}
