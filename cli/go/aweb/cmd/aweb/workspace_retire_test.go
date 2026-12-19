package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// retireSeat is a connected local seat of world's team whose home also holds
// the team key, the precondition of an exact retirement. It returns the home,
// the seat's certificate and its workspace ID.
func retireSeat(t *testing.T, ctx context.Context, world *serviceTeam, alias string) (string, *awid.TeamCertificate, string) {
	t.Helper()
	home := world.connected(t, ctx, alias)
	keyPath := filepath.Join(home, "team-keys", world.domain, world.team+".key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(keyPath, world.teamKey); err != nil {
		t.Fatal(err)
	}
	signed, err := standinghome.LoadSignedService(resolvedHome(t, home), "")
	if err != nil {
		t.Fatalf("the seat's binding: %v", err)
	}
	membership := signed.Workspace.Membership(world.teamID)
	if membership == nil || membership.WorkspaceID == "" {
		t.Fatalf("the seat has no workspace: %+v", signed.Workspace)
	}
	return home, signed.Certificate, membership.WorkspaceID
}

// countDeletes counts the workspace deletes retirement sends, sending them.
func countDeletes(t *testing.T) *atomic.Int32 {
	t.Helper()
	var sent atomic.Int32
	retireDeleteWorkspace = func(ctx context.Context, c *aweb.Client, id string) (*aweb.DeleteWorkspaceResponse, error) {
		sent.Add(1)
		return c.WorkspaceDelete(ctx, id)
	}
	t.Cleanup(func() { retireDeleteWorkspace = deleteWorkspace })
	return &sent
}

func certificateStatus(t *testing.T, ctx context.Context, world *teamWorld, certificateID string) string {
	t.Helper()
	status, err := world.registry.GetTeamCertificateStatus(ctx, world.stack.RegistryURL, world.domain, world.team, certificateID)
	if err != nil {
		t.Fatal(err)
	}
	return status.Status
}

func wantRelease(t *testing.T, out workspaceRetireOutput, outcome, code, workspaceID, certificateID string) {
	t.Helper()
	r := out.Release
	if r.Effect != "retire_member" || r.Outcome != outcome || r.Code != code || r.Target.WorkspaceID != workspaceID || r.Target.CertificateID != certificateID {
		t.Fatalf("release %+v, want %s/%s for %s %s", r, outcome, code, workspaceID, certificateID)
	}
}

func retainedExit(err error) int {
	var retained *retainedResult
	if errors.As(err, &retained) {
		return retained.exit
	}
	return 0
}

// The member's own exact retirement: its workspace is deleted under its own
// certificate, the cleanup confirmed, and the certificate revoked with the
// team key, so the alias is released. The receipt records the completion,
// and the same command again returns it without sending another delete.
func TestWorkspaceRetireConfirms(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "seat")
	deletes := countDeletes(t)

	out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	wantRelease(t, out, "confirmed", "retired_and_revoked", workspaceID, cert.CertificateID)
	if !out.IdentityDeleted || !out.AliasReleased || out.RetirementCode != "retired_and_revoked" || out.WorkspaceID != workspaceID || out.Alias != "seat" {
		t.Fatalf("retire %+v", out)
	}
	if out.Release.Subject.Alias != "seat" || out.Release.Subject.DID != cert.MemberDIDKey || out.Release.Subject.StableID != "" || out.Release.TeamID != world.teamID {
		t.Fatalf("release subject %+v", out.Release)
	}
	if !filepath.IsAbs(out.ReceiptPath) {
		t.Fatalf("receipt path %q is not absolute", out.ReceiptPath)
	}
	if got := certificateStatus(t, ctx, world.teamWorld, cert.CertificateID); got != "revoked" {
		t.Fatalf("certificate status %s, want revoked", got)
	}

	again, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if err != nil || again.Release.Outcome != "confirmed" {
		t.Fatalf("the same retirement again: %+v, %v", again, err)
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("%d deletes sent, want 1", got)
	}
}

// With the workspace deleted and no team key left to revoke with, the
// result is pending and retained with exit 1: the key holder revokes, and
// the same command then confirms from the registry's status without a key,
// sending no second delete.
func TestWorkspaceRetireHandsOffToTheKeyHolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "seat")
	deletes := countDeletes(t)
	afterRetireCleanup = func() {
		if err := os.RemoveAll(filepath.Join(home, "team-keys")); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterRetireCleanup = nil })

	out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if retainedExit(err) != 1 {
		t.Fatalf("retire without the key after cleanup: %v, want a retained result with exit 1", err)
	}
	afterRetireCleanup = nil
	wantRelease(t, out, "pending", "retired_key_holder_required", workspaceID, cert.CertificateID)
	if out.AliasReleased || !out.IdentityDeleted || out.RetirementCode != "retired_key_holder_required" || out.NextStep == "" {
		t.Fatalf("pending result %+v", out)
	}

	if err := world.registry.RevokeCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, cert.CertificateID, world.teamKey); err != nil {
		t.Fatal(err)
	}
	done, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if err != nil {
		t.Fatalf("the same retirement after the key holder revoked: %v", err)
	}
	wantRelease(t, done, "confirmed", "retired_and_revoked", workspaceID, cert.CertificateID)
	if got := deletes.Load(); got != 1 {
		t.Fatalf("%d deletes sent, want 1", got)
	}
}

// A revocation that fails after the confirmed cleanup is unknown, retained
// with exit 1, and the same command completes it without a second delete.
func TestWorkspaceRetireResumesAnUnconfirmedRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "seat")
	deletes := countDeletes(t)
	retireRevokeCertificate = func(context.Context, *awid.RegistryClient, string, string, string, string, ed25519.PrivateKey) error {
		return errors.New("registry unreachable")
	}

	out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	retireRevokeCertificate = revokeCertificate
	if retainedExit(err) != 1 {
		t.Fatalf("retire with the revocation failing: %v, want a retained result with exit 1", err)
	}
	wantRelease(t, out, "unknown", "retired_revocation_pending", workspaceID, cert.CertificateID)
	if got := certificateStatus(t, ctx, world.teamWorld, cert.CertificateID); got != "active" {
		t.Fatalf("certificate status %s after a failed revocation", got)
	}

	done, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if err != nil {
		t.Fatalf("the same retirement again: %v", err)
	}
	wantRelease(t, done, "confirmed", "retired_and_revoked", workspaceID, cert.CertificateID)
	if got := deletes.Load(); got != 1 {
		t.Fatalf("%d deletes sent, want 1", got)
	}
}

// A delete that was sent but whose exact cleanup is not confirmed is
// workspace_cleanup_incomplete: unknown, exit 1, the prepared receipt kept
// and the certificate left alone.
func TestWorkspaceRetireKeepsAnUnconfirmedCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "seat")
	retireDeleteWorkspace = func(context.Context, *aweb.Client, string) (*aweb.DeleteWorkspaceResponse, error) {
		return nil, errors.New("connection reset")
	}
	t.Cleanup(func() { retireDeleteWorkspace = deleteWorkspace })

	_, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	var typed *refusal
	if !errors.As(err, &typed) || typed.code != "workspace_cleanup_incomplete" || typed.exit != 1 || retireReleaseOf(typed) == nil || retireReleaseOf(typed).Outcome != "unknown" {
		t.Fatalf("an unconfirmed cleanup: %#v", err)
	}
	receipt, err := os.ReadFile(filepath.Join(home, "retirements", strings.ToLower(workspaceID)+".json"))
	if err != nil || !strings.Contains(string(receipt), `"identity_deleted":false`) {
		t.Fatalf("the prepared receipt: %s, %v", receipt, err)
	}
	if got := certificateStatus(t, ctx, world.teamWorld, cert.CertificateID); got != "active" {
		t.Fatalf("certificate status %s after an unconfirmed cleanup", got)
	}
}

// Each preflight refusal is exit 2 with {error, release}, outcome refused and
// the matching code, before anything is sent or written.
func TestWorkspaceRetireRefusesBeforeSending(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	deletes := countDeletes(t)
	refused := func(t *testing.T, home, workspaceID, certificateID, code string) {
		t.Helper()
		before := homeFiles(t, home)
		_, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, certificateID, world.stack.TXTResolver(), retirementAuthority{})
		var typed *refusal
		if !errors.As(err, &typed) || typed.code != code || typed.exit != 2 || retireReleaseOf(typed) == nil ||
			retireReleaseOf(typed).Outcome != "refused" || retireReleaseOf(typed).Code != code ||
			retireReleaseOf(typed).Target.WorkspaceID != workspaceID || retireReleaseOf(typed).Target.CertificateID != certificateID {
			t.Fatalf("retire: %#v, want %s refused", err, code)
		}
		wantUnchanged(t, home, before)
	}

	t.Run("not its own workspace", func(t *testing.T) {
		home, cert, _ := retireSeat(t, ctx, world, "notown")
		refused(t, home, "6f1f5c1e-0000-4000-8000-000000000000", cert.CertificateID, "not_own_workspace")
	})
	t.Run("another certificate", func(t *testing.T) {
		home, _, workspaceID := retireSeat(t, ctx, world, "othercert")
		refused(t, home, workspaceID, "not-the-certificate", "subject_mismatch")
	})
	t.Run("no team key", func(t *testing.T) {
		home, cert, workspaceID := retireSeat(t, ctx, world, "nokey")
		if err := os.RemoveAll(filepath.Join(home, "team-keys")); err != nil {
			t.Fatal(err)
		}
		refused(t, home, workspaceID, cert.CertificateID, "controller_key_missing")
	})
	t.Run("a key that is not the team's", func(t *testing.T) {
		home, cert, workspaceID := retireSeat(t, ctx, world, "wrongkey")
		if err := awid.SaveSigningKey(filepath.Join(home, "team-keys", world.domain, world.team+".key"), newKey(t)); err != nil {
			t.Fatal(err)
		}
		refused(t, home, workspaceID, cert.CertificateID, "controller_key_missing")
	})
	t.Run("a global identity", func(t *testing.T) {
		home, cert, workspaceID := retireSeat(t, ctx, world, "global")
		identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home, "identity.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		identity.StableID = "did:aw:global"
		identity.IdentityScope = awid.IdentityModeGlobal
		if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(home, "identity.yaml"), identity); err != nil {
			t.Fatal(err)
		}
		refused(t, home, workspaceID, cert.CertificateID, "global_identity")
	})
	t.Run("a hosted team, even holding the key", func(t *testing.T) {
		home, cert, workspaceID := retireSeat(t, ctx, world, "hosted")
		hostedNamespace = func(domain string) bool { return domain == world.domain }
		defer func() { hostedNamespace = isAwebHostedNamespace }()
		refused(t, home, workspaceID, cert.CertificateID, "certificate_binding_unavailable")
	})
	t.Run("a crossed certificate", func(t *testing.T) {
		home, cert, workspaceID := retireSeat(t, ctx, world, "crossed")
		other, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
			Team: awid.BuildTeamID(world.domain, "other"), MemberDIDKey: cert.MemberDIDKey, Alias: "crossed", IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := awid.SaveTeamCertificate(filepath.Join(home, filepath.FromSlash(awconfig.TeamCertificateRelativePath(world.teamID))), other); err != nil {
			t.Fatal(err)
		}
		refused(t, home, workspaceID, cert.CertificateID, "certificate_binding_unavailable")
	})
	t.Run("a pin the namespace does not allow", func(t *testing.T) {
		home, cert, workspaceID := retireSeat(t, ctx, world, "pinned")
		before := homeFiles(t, home)
		_, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, otherRegistryRecord{world.stack.TXTResolver(), world.domain}, retirementAuthority{})
		var typed *refusal
		if !errors.As(err, &typed) || typed.code != "certificate_binding_unavailable" || typed.exit != 2 {
			t.Fatalf("retire under a record naming another registry: %#v", err)
		}
		wantUnchanged(t, home, before)
	})
	if got := deletes.Load(); got != 0 {
		t.Fatalf("%d deletes sent by refusals", got)
	}
}

// otherRegistryRecord answers domain's _awid record naming another
// registry, and every other name as resolver does.
type otherRegistryRecord struct {
	resolver awid.TXTResolver
	domain   string
}

func (r otherRegistryRecord) LookupTXT(ctx context.Context, name string) ([]string, error) {
	records, err := r.resolver.LookupTXT(ctx, name)
	if err != nil || name != awid.AWIDTXTName(r.domain) {
		return records, err
	}
	for i, record := range records {
		if strings.HasPrefix(strings.TrimSpace(record), "awid=") {
			parts := strings.Split(record, ";")
			kept := parts[:0]
			for _, part := range parts {
				if !strings.HasPrefix(strings.TrimSpace(part), "registry=") {
					kept = append(kept, part)
				}
			}
			records[i] = strings.Join(kept, ";") + "; registry=https://elsewhere.example;"
		}
	}
	return records, nil
}

// A resume checks its receipt against the selected binding before any
// request: a receipt naming another registry than the pin is refused and
// kept, and so is a resume under a record that no longer allows the pin.
func TestWorkspaceRetireChecksTheReceiptOnResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "seat")
	afterRetireCleanup = func() { _ = os.RemoveAll(filepath.Join(home, "team-keys")) }
	if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); retainedExit(err) != 1 {
		t.Fatalf("retire to a pending receipt: %v", err)
	}
	afterRetireCleanup = nil
	deletes := countDeletes(t)
	receiptPath := filepath.Join(home, "retirements", strings.ToLower(workspaceID)+".json")

	under := homeFiles(t, home)
	_, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, otherRegistryRecord{world.stack.TXTResolver(), world.domain}, retirementAuthority{})
	if refusalCode(err) != "certificate_binding_unavailable" {
		t.Fatalf("resume under a record naming another registry: %v", err)
	}
	wantUnchanged(t, home, under)

	data, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt map[string]any
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	receipt["registry_url"] = "https://elsewhere.example"
	crossed, _ := json.Marshal(receipt)
	if err := os.WriteFile(receiptPath, crossed, 0o600); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home)
	_, err = executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if refusalCode(err) != "retirement_receipt_unavailable" {
		t.Fatalf("resume of a receipt naming another registry: %v", err)
	}
	wantUnchanged(t, home, before)
	if got := deletes.Load(); got != 0 {
		t.Fatalf("%d deletes sent by refused resumes", got)
	}
}

// Through the built binary: a refusal is one {error, release} on stdout with
// exit 2, and the plain form needs --retire-member.
func TestWorkspaceRetireThroughTheBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, cert, _ := retireSeat(t, ctx, world, "seat")
	bin := buildAweb(t, ctx)
	dir := canonicalDir(t)
	other := "6f1f5c1e-0000-4000-8000-000000000000"

	run := runAweb(t, ctx, bin, dir, world.stack.ServerURL, nil, "--identity-home", home, "workspace", "delete", other,
		"--retire-member", "--expect-certificate", cert.CertificateID, "--json")
	var answer struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
		Release struct {
			Effect  string `json:"effect"`
			Outcome string `json:"outcome"`
			Code    string `json:"code"`
			Target  struct {
				WorkspaceID   string `json:"workspace_id"`
				CertificateID string `json:"certificate_id"`
			} `json:"target"`
		} `json:"release"`
	}
	if err := json.Unmarshal(run.stdout, &answer); err != nil || run.exit != 2 || answer.Error.Code != "not_own_workspace" ||
		answer.Release.Effect != "retire_member" || answer.Release.Outcome != "refused" || answer.Release.Code != "not_own_workspace" ||
		answer.Release.Target.WorkspaceID != other || answer.Release.Target.CertificateID != cert.CertificateID {
		t.Fatalf("exit %d, %v\nstdout: %s\nstderr: %s", run.exit, err, run.stdout, run.stderr)
	}

	plain := runAweb(t, ctx, bin, dir, world.stack.ServerURL, nil, "--identity-home", home, "workspace", "delete", other)
	if plain.exit == 0 {
		t.Fatalf("delete without --retire-member exited 0: %s", plain.stdout)
	}
}

// unconfirmedTeamKey marks the seat's membership's team key evidence
// unconfirmed, so building its team client would read the registry and
// record evidence in teams.yaml; it returns a counter of those rechecks.
func unconfirmedTeamKey(t *testing.T, home string, cert *awid.TeamCertificate) *atomic.Int32 {
	t.Helper()
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil {
		t.Fatal(err)
	}
	state.Memberships[0].TeamKey = &awid.TeamKeyEvidence{DIDKey: cert.TeamDIDKey, State: awid.TeamKeyUnconfirmed}
	if err := awconfig.SaveTeamStateToIdentityHome(home, state); err != nil {
		t.Fatal(err)
	}
	var rechecks atomic.Int32
	recheckTeamKey = func(ctx context.Context, home standinghome.Home, membership *awconfig.TeamMembership, registryURL string, cert *awid.TeamCertificate) error {
		rechecks.Add(1)
		return recheckUnconfirmedTeamKey(ctx, home, membership, registryURL, cert)
	}
	t.Cleanup(func() { recheckTeamKey = recheckUnconfirmedTeamKey })
	return &rechecks
}

// The namespace pin and the receipt are checked before the client reads the
// registry or records key evidence: a crossed pin, fresh or on resume, and a
// crossed receipt are refused with no reconfirmation and no home write, and
// a resume after the confirmed cleanup goes straight to controller work.
func TestWorkspaceRetireChecksBeforeTheClientReconfirms(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	crossedPin := otherRegistryRecord{world.stack.TXTResolver(), world.domain}

	home, cert, workspaceID := retireSeat(t, ctx, world, "fresh")
	rechecks := unconfirmedTeamKey(t, home, cert)
	before := homeFiles(t, home)
	if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, crossedPin, retirementAuthority{}); refusalCode(err) != "certificate_binding_unavailable" {
		t.Fatalf("fresh retirement under a crossed pin: %v", err)
	}
	wantUnchanged(t, home, before)
	if got := rechecks.Load(); got != 0 {
		t.Fatalf("%d team key rechecks before the crossed pin was refused", got)
	}

	home, cert, workspaceID = retireSeat(t, ctx, world, "resumed")
	afterRetireCleanup = func() { _ = os.RemoveAll(filepath.Join(home, "team-keys")) }
	if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); retainedExit(err) != 1 {
		t.Fatalf("retire to a pending receipt: %v", err)
	}
	afterRetireCleanup = nil
	rechecks = unconfirmedTeamKey(t, home, cert)
	before = homeFiles(t, home)
	if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, crossedPin, retirementAuthority{}); refusalCode(err) != "certificate_binding_unavailable" {
		t.Fatalf("resume under a crossed pin: %v", err)
	}
	wantUnchanged(t, home, before)

	receiptPath := filepath.Join(home, "retirements", strings.ToLower(workspaceID)+".json")
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	crossed := strings.Replace(string(data), `"version":1`, `"version":7`, 1)
	if err := os.WriteFile(receiptPath, []byte(crossed), 0o600); err != nil {
		t.Fatal(err)
	}
	before = homeFiles(t, home)
	if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); refusalCode(err) != "retirement_receipt_unavailable" {
		t.Fatalf("resume of a crossed receipt: %v", err)
	}
	wantUnchanged(t, home, before)
	if err := os.WriteFile(receiptPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	// After the confirmed cleanup only controller work remains: the key
	// holder's revocation confirms with no team client built.
	if err := world.registry.RevokeCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, cert.CertificateID, world.teamKey); err != nil {
		t.Fatal(err)
	}
	if out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); err != nil || out.Release.Outcome != "confirmed" {
		t.Fatalf("resume after the key holder revoked: %+v, %v", out, err)
	}
	if got := rechecks.Load(); got != 0 {
		t.Fatalf("%d team key rechecks across refused resumes and a controller-only resume", got)
	}
}

// The receipt and its lock are read as the home's records are: a linked
// receipt, a linked lock and an oversized receipt are refused, and the home
// is left as it was.
func TestWorkspaceRetireReadsTheReceiptAsARecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	pending := func(t *testing.T, alias string) (string, *awid.TeamCertificate, string, string) {
		home, cert, workspaceID := retireSeat(t, ctx, world, alias)
		afterRetireCleanup = func() { _ = os.RemoveAll(filepath.Join(home, "team-keys")) }
		defer func() { afterRetireCleanup = nil }()
		if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); retainedExit(err) != 1 {
			t.Fatalf("retire to a pending receipt: %v", err)
		}
		return home, cert, workspaceID, filepath.Join(home, "retirements", strings.ToLower(workspaceID)+".json")
	}
	refusedResume := func(t *testing.T, home string, cert *awid.TeamCertificate, workspaceID string) {
		t.Helper()
		before := homeFiles(t, home)
		if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); refusalCode(err) != "retirement_receipt_unavailable" {
			t.Fatalf("resume: %v, want retirement_receipt_unavailable", err)
		}
		wantUnchanged(t, home, before)
	}
	t.Run("a linked receipt", func(t *testing.T) {
		home, cert, workspaceID, receipt := pending(t, "linkedreceipt")
		moved := filepath.Join(canonicalDir(t), "receipt.json")
		if err := os.Rename(receipt, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, receipt); err != nil {
			t.Fatal(err)
		}
		refusedResume(t, home, cert, workspaceID)
	})
	t.Run("a linked lock", func(t *testing.T) {
		home, cert, workspaceID, receipt := pending(t, "linkedlock")
		if err := os.Remove(receipt + ".lock"); err != nil {
			t.Fatal(err)
		}
		elsewhere := filepath.Join(canonicalDir(t), "elsewhere.lock")
		if err := os.WriteFile(elsewhere, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, receipt+".lock"); err != nil {
			t.Fatal(err)
		}
		refusedResume(t, home, cert, workspaceID)
	})
	t.Run("an oversized receipt", func(t *testing.T) {
		home, cert, workspaceID, receipt := pending(t, "oversized")
		// A valid receipt followed by a mebibyte of space still decodes; only
		// the bound refuses it.
		data, err := os.ReadFile(receipt)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(receipt, append(data, []byte(strings.Repeat(" ", 1<<20))...), 0o600); err != nil {
			t.Fatal(err)
		}
		refusedResume(t, home, cert, workspaceID)
	})
}

// The answer echoes this invocation's own target, as given, and the retry
// instruction quotes each argument as a shell reads it.
func TestWorkspaceRetireEchoesItsInvocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "echo")

	padded := " " + workspaceID
	_, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), padded, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	var typed *refusal
	if !errors.As(err, &typed) || typed.code != "not_own_workspace" || retireReleaseOf(typed).Target.WorkspaceID != padded {
		t.Fatalf("a padded target: %#v", err)
	}
	// The refusal still reports the subject the home's reading names.
	if retireReleaseOf(typed).TeamID != world.teamID || retireReleaseOf(typed).Subject.Alias != "echo" || retireReleaseOf(typed).Subject.DID != cert.MemberDIDKey || retireReleaseOf(typed).Subject.StableID != "" {
		t.Fatalf("a padded target's release %+v, want the checked team and subject", retireReleaseOf(typed))
	}

	afterRetireCleanup = func() { _ = os.RemoveAll(filepath.Join(home, "team-keys")) }
	if _, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{}); retainedExit(err) != 1 {
		t.Fatalf("retire to a pending receipt: %v", err)
	}
	afterRetireCleanup = nil
	upper := strings.ToUpper(workspaceID)
	out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), upper, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if retainedExit(err) != 1 || out.WorkspaceID != upper || out.Release.Target.WorkspaceID != upper {
		t.Fatalf("a case-variant resume: %+v, %v; want this invocation's target %s", out, err, upper)
	}

	if got := retryCommand("/tmp/a home/seat", workspaceID, "cert 1"); got != "aweb --identity-home '/tmp/a home/seat' workspace delete "+workspaceID+" --retire-member --expect-certificate 'cert 1' --json" {
		t.Fatalf("retry command %q", got)
	}
}

// The member's delete commits and its response is lost: the result is
// unknown, with the prepared receipt kept and the certificate active. The
// same command again receives the committed result from the server, which
// admits the deleted member's retry of its own delete, then confirms the
// cleanup and revokes the certificate.
func TestWorkspaceRetireRecoversALostDeleteResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home, cert, workspaceID := retireSeat(t, ctx, world, "seat")
	var sent atomic.Int32
	retireDeleteWorkspace = func(ctx context.Context, c *aweb.Client, id string) (*aweb.DeleteWorkspaceResponse, error) {
		deleted, err := c.WorkspaceDelete(ctx, id)
		if sent.Add(1) == 1 {
			if err != nil || deleted == nil || !deleted.IdentityDeleted {
				t.Fatalf("the first delete did not commit: %+v, %v", deleted, err)
			}
			return nil, errors.New("the response was lost")
		}
		return deleted, err
	}
	t.Cleanup(func() { retireDeleteWorkspace = deleteWorkspace })

	_, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	var typed *refusal
	if !errors.As(err, &typed) || typed.code != "workspace_cleanup_incomplete" || typed.exit != 1 || retireReleaseOf(typed).Outcome != "unknown" {
		t.Fatalf("the lost response: %#v", err)
	}
	if got := certificateStatus(t, ctx, world.teamWorld, cert.CertificateID); got != "active" {
		t.Fatalf("certificate status %s after the lost response", got)
	}

	out, err := executeWorkspaceRetire(ctx, resolvedHome(t, home), workspaceID, cert.CertificateID, world.stack.TXTResolver(), retirementAuthority{})
	if err != nil {
		t.Fatalf("the same retirement again: %v", err)
	}
	wantRelease(t, out, "confirmed", "retired_and_revoked", workspaceID, cert.CertificateID)
	if !out.IdentityDeleted || !out.AliasReleased || out.DeletedAt == "" {
		t.Fatalf("recovered retirement %+v", out)
	}
	if got := certificateStatus(t, ctx, world.teamWorld, cert.CertificateID); got != "revoked" {
		t.Fatalf("certificate status %s, want revoked", got)
	}
	if got := sent.Load(); got != 2 {
		t.Fatalf("%d deletes sent, want the original and one retry", got)
	}
}

// retireReleaseOf is the retirement release a refusal carries, or nil.
func retireReleaseOf(r *refusal) *retireRelease {
	release, _ := r.release.(*retireRelease)
	return release
}
