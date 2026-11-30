package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	aweb "github.com/awebai/aw"
	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/registrysel"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/spf13/cobra"
)

// workspace delete WORKSPACE_ID --retire-member --expect-certificate CERT is
// aw's own local retirement (cli/go/cmd/aw/workspace_local_retire.go and
// workspace.go:337-420 at 8a93651be7) on the standing home, in the standing
// integration contract's exact form (its retire_member,
// retire_member_refused and retire_member_hosted_refused entries;
// docs/design/aweb-cli.md section 1.3). The member deletes
// its own workspace under its own certificate, the service's cleanup of that
// exact workspace is confirmed, and the certificate is revoked with the team
// key the home holds, with aw's retained receipt carrying a retry across each
// step. What the standing home changes (install 72a98e72):
//   - only this form is carried: there is no plain delete or leave;
//   - the selection is checked on the same locked reading the delete is
//     signed with, before any request, and refusals report the release;
//   - a fresh retirement needs the team's controller key, proved against the
//     certificate's status at the pin;
//   - a hosted team is refused before any effect, even with a key;
//   - the registry is the binding's pin, recorded in the receipt and checked
//     against it, and the namespace's _awid record, on every run.

type workspaceDeleteRecord struct {
	WorkspaceID         string `json:"workspace_id"`
	Alias               string `json:"alias"`
	DeletedAt           string `json:"deleted_at"`
	IdentityDeleted     bool   `json:"identity_deleted"`
	AliasReleased       bool   `json:"alias_released"`
	AliasReleasedReason string `json:"alias_released_reason,omitempty"`
	RetirementCode      string `json:"retirement_code,omitempty"`
	ReceiptPath         string `json:"receipt_path,omitempty"`
	NextStep            string `json:"next_step,omitempty"`
}

type retireSubject struct {
	Alias    string `json:"alias"`
	DID      string `json:"did"`
	StableID string `json:"stable_id"`
}

type retireTarget struct {
	WorkspaceID   string `json:"workspace_id"`
	CertificateID string `json:"certificate_id"`
}

type retireRelease struct {
	Effect   string        `json:"effect"`
	TeamID   string        `json:"team_id"`
	Subject  retireSubject `json:"subject"`
	Target   retireTarget  `json:"target"`
	Outcome  string        `json:"outcome"`
	Code     string        `json:"code"`
	NextStep string        `json:"next_step"`
}

type workspaceRetireOutput struct {
	workspaceDeleteRecord
	Release retireRelease `json:"release"`
}

// retirementReceipt is aw's localRetirementReceipt, in its format.
type retirementReceipt struct {
	Version       int                   `json:"version"`
	TeamID        string                `json:"team_id"`
	CertificateID string                `json:"certificate_id"`
	MemberDIDKey  string                `json:"member_did_key"`
	RegistryURL   string                `json:"registry_url"`
	Revoked       bool                  `json:"revoked"`
	Delete        workspaceDeleteRecord `json:"delete"`
}

const (
	retirementReceiptVersion = 1
	retiredAndRevoked        = "retired_and_revoked"
	retiredRevocationPending = "retired_revocation_pending"
	retiredKeyHolderRequired = "retired_key_holder_required"
)

// workspaceIDPattern is aw's (workspace.go:892).
var workspaceIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// The seams below are variables so a test can count or fail each effect.
var (
	retireDeleteWorkspace   = deleteWorkspace
	retireRevokeCertificate = revokeCertificate
	afterRetireCleanup      func()
	hostedNamespace         = isAwebHostedNamespace
)

func deleteWorkspace(ctx context.Context, c *aweb.Client, workspaceID string) (*aweb.DeleteWorkspaceResponse, error) {
	return c.WorkspaceDelete(ctx, workspaceID)
}

func newWorkspaceDeleteCmd() *cobra.Command {
	var retire bool
	var expect string
	cmd := &cobra.Command{
		Use:   "delete WORKSPACE_ID",
		Short: "Retire this home's own membership: delete its workspace and revoke its certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !retire {
				return usage("workspace delete needs --retire-member: the standing client carries only the exact retirement of this home's own membership")
			}
			if strings.TrimSpace(expect) == "" {
				return usage("--expect-certificate is required: the certificate ID this retirement revokes")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeWorkspaceRetire(cmd.Context(), home, args[0], expect, &awid.NetTXTResolver{})
			var retained *retainedResult
			if err == nil || errors.As(err, &retained) {
				if perr := printOutput(cmd, out, formatWorkspaceDelete); perr != nil {
					return fmt.Errorf("write retirement result: %w. Retain this identity home and follow its receipt before retrying", perr)
				}
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&retire, "retire-member", false, "Retire this home's own membership")
	cmd.Flags().StringVar(&expect, "expect-certificate", "", "The certificate ID the retirement revokes")
	return cmd
}

// executeWorkspaceRetire retires the home's own membership in its selected
// team: workspaceID must be the membership's workspace and expect its
// certificate. A confirmed retirement returns its result; a pending or
// unknown one returns its retained result with a *retainedResult; a refusal,
// or a cleanup not confirmed, returns a *refusal carrying its release.
func executeWorkspaceRetire(ctx context.Context, home standinghome.Home, workspaceID, expect string, resolver awid.TXTResolver) (workspaceRetireOutput, error) {
	workspaceID, expect = strings.TrimSpace(workspaceID), strings.TrimSpace(expect)
	release := retireRelease{Effect: "retire_member", Target: retireTarget{WorkspaceID: workspaceID, CertificateID: expect}}
	retry := fmt.Sprintf("aweb --identity-home %s workspace delete %s --retire-member --expect-certificate %s --json", home.Root, workspaceID, expect)
	refused := func(code, format string, args ...any) error {
		r := refuse(code, format, args...)
		rel := release
		rel.Outcome, rel.Code = "refused", code
		r.release = &rel
		return r
	}
	// unconfirmed is a failure after the delete may have been sent: its
	// outcome is unknown and the receipt is kept for the same command.
	unconfirmed := func(code, format string, args ...any) error {
		r := refuse(code, format, args...)
		r.exit = 1
		rel := release
		rel.Outcome, rel.Code, rel.NextStep = "unknown", code, "Retain this identity home and its receipt and rerun: "+retry
		r.release = &rel
		return r
	}

	if !workspaceIDPattern.MatchString(workspaceID) {
		return workspaceRetireOutput{}, refused("not_own_workspace", "%q is not a workspace ID; name this home's own workspace ID", workspaceID)
	}
	receiptPath, err := awconfig.IdentityHomePath(awconfig.IdentityHome{Root: home.Root}, "retirements/"+strings.ToLower(workspaceID)+".json")
	if err != nil {
		return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "the retirement receipt path: %v", err)
	}
	_, statErr := os.Lstat(receiptPath)
	resuming := statErr == nil

	var domain, team string
	var teamKey ed25519.PrivateKey
	client, signed, err := signedTeamClient(ctx, home, "", func(s standinghome.SignedService) error {
		release.TeamID = s.Team
		release.Subject = retireSubject{Alias: s.Certificate.Alias, DID: s.Certificate.MemberDIDKey, StableID: strings.TrimSpace(s.Identity.StableID)}
		var err error
		if domain, team, err = awid.ParseTeamID(s.Team); err != nil {
			return refused("certificate_binding_unavailable", "the selected team %q: %v", s.Team, err)
		}
		if hostedNamespace(domain) {
			return refused("certificate_binding_unavailable", "team %s is hosted: its exact retirement target and receipt are not proved for hosted teams", s.Team)
		}
		if awid.NormalizeIdentityScope(s.Identity.IdentityScope) == awid.IdentityModeGlobal || strings.TrimSpace(s.Identity.StableID) != "" {
			return refused("global_identity", "this home's identity is global; a global identity is retired by team-authorized removal")
		}
		membership := s.Workspace.Membership(s.Team)
		if membership == nil || !strings.EqualFold(strings.TrimSpace(membership.WorkspaceID), workspaceID) {
			return refused("not_own_workspace", "workspace %s is not this home's own workspace in %s", workspaceID, s.Team)
		}
		cert := s.Certificate
		if cert.CertificateID != expect || cert.Alias != strings.TrimSpace(membership.Alias) || awid.NormalizeIdentityScope(cert.IdentityScope) != awid.IdentityModeLocal {
			return refused("subject_mismatch", "certificate %s is not this local member's certificate in %s", expect, s.Team)
		}
		if resuming {
			return nil
		}
		key, err := standinghome.LoadTeamKey(home.Root, domain, team)
		if err != nil {
			return refused("controller_key_missing", "this home holds no usable team key for %s: %v", s.Team, err)
		}
		if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != cert.TeamDIDKey {
			return refused("controller_key_missing", "the team key this home holds for %s is not the key that issued its certificate", s.Team)
		}
		teamKey = key
		return nil
	})
	if err != nil {
		var typed *refusal
		if errors.As(err, &typed) {
			return workspaceRetireOutput{}, err
		}
		return workspaceRetireOutput{}, refused("certificate_binding_unavailable", "the binding of this home could not be proved: %v", err)
	}
	cert, pin := signed.Certificate, signed.Registry
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return workspaceRetireOutput{}, refused("certificate_binding_unavailable", "the registry pin of %s is not allowed: %v", signed.Team, err)
	}
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(pin); err != nil {
		return workspaceRetireOutput{}, refused("certificate_binding_unavailable", "%v", err)
	}
	if !resuming {
		// The key must be the team's current key, as the certificate's status
		// at the pin shows.
		status, err := registry.GetTeamCertificateStatus(ctx, pin, domain, team, cert.CertificateID)
		if err != nil {
			return workspaceRetireOutput{}, refused("certificate_binding_unavailable", "read certificate %s at %s: %v", cert.CertificateID, pin, err)
		}
		if status.TeamID != signed.Team || status.Status != "active" {
			return workspaceRetireOutput{}, refused("certificate_binding_unavailable", "the registry holds certificate %s as %s in %s", cert.CertificateID, status.Status, status.TeamID)
		}
		if status.TeamDIDKey != awid.ComputeDIDKey(teamKey.Public().(ed25519.PublicKey)) {
			return workspaceRetireOutput{}, refused("controller_key_missing", "the team key this home holds is not %s's current key", signed.Team)
		}
	}

	// The receipt is serialized by aw's per-receipt lock; no request is made
	// under the standing home's lock.
	if err := os.MkdirAll(filepath.Dir(receiptPath), 0o700); err != nil {
		return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "the retirement receipt directory: %v", err)
	}
	lock, err := awconfig.TryLockExclusive(receiptPath + ".lock")
	if err != nil {
		return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "lock retirement receipt: %v; let the active retirement finish, then retry", err)
	}
	defer lock.Close()

	var receipt retirementReceipt
	data, err := os.ReadFile(receiptPath)
	switch {
	case errors.Is(err, os.ErrNotExist) && !resuming:
		receipt = retirementReceipt{
			Version: retirementReceiptVersion, TeamID: signed.Team, CertificateID: cert.CertificateID,
			MemberDIDKey: cert.MemberDIDKey, RegistryURL: pin,
			Delete: workspaceDeleteRecord{WorkspaceID: workspaceID, Alias: cert.Alias},
		}
		if err := saveRetirementReceipt(receiptPath, receipt); err != nil {
			return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "save the prepared retirement receipt: %v", err)
		}
	case err != nil:
		return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "read the retirement receipt: %v; retain this identity home and repair it before retrying", err)
	default:
		if err := json.Unmarshal(data, &receipt); err != nil {
			return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "read the retirement receipt: %v; retain this identity home and repair it before retrying", err)
		}
	}
	if receipt.Version != retirementReceiptVersion || receipt.TeamID != signed.Team || receipt.MemberDIDKey != cert.MemberDIDKey ||
		!strings.EqualFold(receipt.Delete.WorkspaceID, workspaceID) || receipt.Delete.Alias != cert.Alias ||
		receipt.CertificateID != expect || receipt.RegistryURL != pin || (receipt.Revoked && !receipt.Delete.IdentityDeleted) {
		return workspaceRetireOutput{}, refused("retirement_receipt_unavailable", "the retirement receipt does not match this exact member, workspace, certificate and registry; it is kept, and the home's original binding is needed to retry")
	}

	if !receipt.Delete.IdentityDeleted {
		deleted, err := retireDeleteWorkspace(ctx, client, receipt.Delete.WorkspaceID)
		if err != nil {
			return workspaceRetireOutput{}, unconfirmed("workspace_cleanup_incomplete", "workspace cleanup is not confirmed: %v; the prepared receipt is kept", err)
		}
		if deleted == nil || !strings.EqualFold(deleted.WorkspaceID, receipt.Delete.WorkspaceID) || deleted.Alias != receipt.Delete.Alias || !deleted.IdentityDeleted {
			return workspaceRetireOutput{}, unconfirmed("workspace_cleanup_incomplete", "workspace delete did not confirm cleanup of this exact member and workspace; the prepared receipt is kept")
		}
		receipt.Delete.DeletedAt = deleted.DeletedAt
		receipt.Delete.IdentityDeleted = true
		if err := saveRetirementReceipt(receiptPath, receipt); err != nil {
			return workspaceRetireOutput{}, unconfirmed("retirement_receipt_unavailable", "save the confirmed workspace cleanup: %v", err)
		}
	}
	if afterRetireCleanup != nil {
		afterRetireCleanup()
	}
	return finishRetirement(ctx, home, registry, receiptPath, receipt, release, retry)
}

// finishRetirement is aw's finishLocalControllerRevocation: after the
// confirmed cleanup only controller work remains. The certificate's status
// is read before the key is loaded, so a revocation the key holder completed
// confirms without a key here, and a new revocation is read back.
func finishRetirement(ctx context.Context, home standinghome.Home, registry *awid.RegistryClient, path string, receipt retirementReceipt, release retireRelease, retry string) (workspaceRetireOutput, error) {
	out := workspaceRetireOutput{workspaceDeleteRecord: receipt.Delete, Release: release}
	out.ReceiptPath = path
	retained := func(outcome, code, nextStep, format string, args ...any) (workspaceRetireOutput, error) {
		out.RetirementCode, out.AliasReleasedReason, out.NextStep = code, code, nextStep
		out.Release.Outcome, out.Release.Code, out.Release.NextStep = outcome, code, nextStep
		return out, &retainedResult{exit: 1, message: fmt.Sprintf(format, args...)}
	}
	confirmed := func() (workspaceRetireOutput, error) {
		out.AliasReleased, out.AliasReleasedReason, out.RetirementCode, out.NextStep = true, retiredAndRevoked, retiredAndRevoked, ""
		out.Release.Outcome, out.Release.Code, out.Release.NextStep = "confirmed", retiredAndRevoked, ""
		return out, nil
	}
	unknown := "Retain this identity home and its receipt and rerun: " + retry
	if receipt.Revoked {
		return confirmed()
	}
	domain, team, err := awid.ParseTeamID(receipt.TeamID)
	if err != nil {
		return retained("unknown", retiredRevocationPending, unknown, "the receipt's team: %v", err)
	}
	status, err := registry.GetTeamCertificateStatus(ctx, receipt.RegistryURL, domain, team, receipt.CertificateID)
	if err != nil {
		return retained("unknown", retiredRevocationPending, unknown, "workspace was deleted but certificate revocation is unconfirmed: %v", err)
	}
	if status.Status != "revoked" {
		key, err := standinghome.LoadTeamKey(home.Root, domain, team)
		if errors.Is(err, os.ErrNotExist) || (err == nil && awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != status.TeamDIDKey) {
			return retained("pending", retiredKeyHolderRequired,
				fmt.Sprintf("Retain this identity home and its receipt; the key holder of %s revokes certificate %s, then rerun: %s", receipt.TeamID, receipt.CertificateID, retry),
				"workspace was deleted but certificate revocation needs the team's key holder")
		}
		if err != nil {
			return retained("unknown", retiredRevocationPending, unknown, "read the team key: %v", err)
		}
		if err := retireRevokeCertificate(ctx, registry, receipt.RegistryURL, domain, team, receipt.CertificateID, key); err != nil {
			return retained("unknown", retiredRevocationPending, unknown, "workspace was deleted but certificate revocation is unconfirmed: %v", err)
		}
		if status, err = registry.GetTeamCertificateStatus(ctx, receipt.RegistryURL, domain, team, receipt.CertificateID); err != nil || status.Status != "revoked" {
			return retained("unknown", retiredRevocationPending, unknown, "the registry did not confirm certificate revocation: %v", err)
		}
	}
	receipt.Revoked = true
	if err := saveRetirementReceipt(path, receipt); err != nil {
		return retained("unknown", retiredRevocationPending, unknown, "certificate revocation was confirmed but saving its receipt failed: %v", err)
	}
	return confirmed()
}

func saveRetirementReceipt(path string, receipt retirementReceipt) error {
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return awid.AtomicWriteFile(path, encoded)
}

// revokeCertificate is aw's revokeRegistryTeamCertificate (id_team.go:2733-
// 2780): a registry answer that the certificate is already revoked is a
// completed revocation, and any other refusal is an error.
func revokeCertificate(ctx context.Context, registry *awid.RegistryClient, registryURL, domain, team, certificateID string, teamKey ed25519.PrivateKey) error {
	err := registry.RevokeCertificate(ctx, registryURL, domain, team, certificateID, teamKey)
	if err == nil || registryReportsCertificateAlreadyRevoked(err) {
		return nil
	}
	return fmt.Errorf("revoke certificate: %w", err)
}

// registryReportsCertificateAlreadyRevoked is aw's: the registry's own
// already-revoked answer, not any 409.
func registryReportsCertificateAlreadyRevoked(err error) bool {
	status, ok := awid.HTTPStatusCode(err)
	if !ok || status != http.StatusConflict {
		return false
	}
	body, ok := awid.HTTPErrorBody(err)
	if !ok {
		return false
	}
	var envelope struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &envelope) != nil {
		return false
	}
	return strings.Contains(strings.ToLower(envelope.Detail), "already revoked")
}

// isAwebHostedNamespace is aw's (id_team.go:2271-2284).
func isAwebHostedNamespace(domain string) bool {
	normalized := awconfig.NormalizeDomain(domain)
	// Hosted team authority is reserved for the exact aweb.ai zone and valid
	// DNS-label subdomains below it. The leading dot in the suffix is the
	// boundary; lookalikes such as evil-aweb.ai or aweb.ai.example.com must not
	// route to hosted cloud signing.
	if normalized == "aweb.ai" {
		return true
	}
	if strings.HasPrefix(normalized, ".") || strings.Contains(normalized, "..") {
		return false
	}
	return strings.HasSuffix(normalized, ".aweb.ai")
}

// formatWorkspaceDelete is aw's (workspace.go:840-869).
func formatWorkspaceDelete(v any) string {
	out := v.(workspaceRetireOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Deleted workspace %s (%s)\n", out.Alias, out.WorkspaceID))
	if out.IdentityDeleted {
		sb.WriteString("Deleted local identity: true\n")
	} else {
		sb.WriteString("Deleted local identity: false\n")
	}
	if out.AliasReleased {
		sb.WriteString(fmt.Sprintf("Released alias for reuse: true (%s)\n", out.AliasReleasedReason))
	} else {
		sb.WriteString(fmt.Sprintf("Released alias for reuse: false (%s)\n", out.AliasReleasedReason))
	}
	if strings.TrimSpace(out.DeletedAt) != "" {
		sb.WriteString(fmt.Sprintf("Deleted at: %s\n", out.DeletedAt))
	}
	if out.RetirementCode != "" {
		fmt.Fprintf(&sb, "Retirement: %s\n", out.RetirementCode)
	}
	if out.ReceiptPath != "" {
		fmt.Fprintf(&sb, "Receipt: %s\n", out.ReceiptPath)
	}
	if out.NextStep != "" {
		fmt.Fprintf(&sb, "%s\n", out.NextStep)
	}
	return sb.String()
}
