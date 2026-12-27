package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The released request builder and native receipt verifier use a real
// registered agent and a real current signed certificate here. The Pilot
// acceptance handler and invitation issuance are separate evidence.
func checkGlobalHostedAcceptanceReadback(t *testing.T, ctx context.Context, world *serviceTeam, home standinghome.Home, subjectID, certID string) {
	service, pin, resolver := world.stack.ServerURL, world.stack.RegistryURL, world.stack.TXTResolver()
	agent, err := verifyPermanentAgent(ctx, home, subjectID, service, resolver)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := permanentAdmissionPreparation(agent)
	if err != nil {
		t.Fatal(err)
	}
	rawToken, err := json.Marshal(map[string]any{"v": 1, "a": service, "t": "aw_inv_" + strings.Repeat("a", 43)})
	if err != nil {
		t.Fatal(err)
	}
	bearer := "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(rawToken)
	token, err := awid.ParseHostedInvitationToken(bearer)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(canonicalDir(t), "invitation")
	if err := os.WriteFile(path, []byte(bearer), 0o600); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home.Root)
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	unsupported := runAweb(t, ctx, client, canonicalDir(t), service, []string{clientZoneEnv + "=" + world.stack.zoneAddress()},
		"--identity-home", home.Root, "id", "team", "accept-invitation", "--subject-id", subjectID,
		"--invitation-file", path, "--namespace", world.domain, "--team", world.team, "--name", "keeper", "--service", service, "--json")
	if unsupported.exit == 0 || !strings.Contains(string(unsupported.stdout)+string(unsupported.stderr), "fixed-agent invitation") {
		t.Fatalf("accept against a service without the fixed profile exit %d\nstdout: %s\nstderr: %s", unsupported.exit, unsupported.stdout, unsupported.stderr)
	}
	wantUnchanged(t, home.Root, before)

	run := globalHostedAccept{
		request: globalAcceptRequest{file: path, team: world.team, namespace: world.domain, name: "keeper", service: service, subject: subjectID},
		team:    seatBindingTeamFacts{ID: world.teamID, RegistryURL: pin, APIBase: service, TeamDIDKey: didOf(world.teamKey)},
		agent:   agent, prepared: prepared, token: token,
	}
	body, err := agentinvitation.BuildAccept(prepared, token, run.request.name)
	if err != nil {
		t.Fatal(err)
	}
	const invite = "10000000-0000-4000-8000-000000000001"
	const admission = "20000000-0000-4000-8000-000000000002"
	q, s := prepared.PreparationHashes()
	digest := hostedAcceptDigest(body.Body())
	kept := newHostedAcceptRecord(hostedAcceptMeta{
		Version: 1, BindingID: invite, AttemptKey: invite, IntentSHA256: digest,
		TeamID: world.teamID, TeamDIDKey: didOf(world.teamKey), RegistryURL: pin, APIBase: service,
		MemberDIDKey: agent.self.record.DID, SubjectID: subjectID, SubjectAddress: agent.self.record.Address,
		Alias: "keeper", CreatorID: agent.owner, SubjectDomain: agent.leaf.Domain(), InvitationFile: path,
		InviteID: invite, AdmissionID: admission, CertificateID: certID, State: "prepared",
	}, hostedAcceptPrivate{Request: body.Body(), RequestSHA256: digest, TokenSHA256: hostedAcceptDigest([]byte(bearer)),
		PreparationRequestSHA256: hex.EncodeToString(q[:]), PreparationResponseSHA256: hex.EncodeToString(s[:])})
	kept, err = run.retain(kept, true, func(*hostedAcceptMeta) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	cert, err := world.registry.FetchTeamCertificate(ctx, pin, world.domain, world.team, certID, agent.self.key)
	if err != nil {
		t.Fatal(err)
	}
	header, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		t.Fatal(err)
	}
	fields := awid.AgentAdmissionResponseFields{TeamID: world.teamID, ServerURL: service, SubjectID: subjectID,
		SubjectDIDKey: agent.self.record.DID, IdentityScope: awid.IdentityModeGlobal, Name: "keeper", TeamCert: header}
	crossed := fields
	crossed.SubjectID = agent.owner
	if _, err := run.retainCertificate(kept, crossed); err == nil {
		t.Fatal("a crossed claimed subject could supply the original certificate")
	}
	kept, err = run.retainCertificate(kept, fields)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		out, err := run.install(ctx, kept)
		if err != nil || out.SubjectID != subjectID || out.CertificateID != certID || out.Status != "admitted" {
			t.Fatalf("exact readback %+v (%v)", out, err)
		}
	}
	crossedRun := run
	crossedRun.request.file = path + "-different"
	if _, err := crossedRun.original(); err == nil {
		t.Fatal("the retained original admitted a different invitation selection")
	}
}
