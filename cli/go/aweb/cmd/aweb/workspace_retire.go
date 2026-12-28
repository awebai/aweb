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

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// workspace delete WORKSPACE_ID --retire-member --expect-certificate CERT is
// aw's own local retirement (cli/go/cmd/aw/workspace_local_retire.go and
// workspace.go:337-420 at 8a93651be7) on the standing home, in the standing
// integration contract's exact form (its retire_member,
// retire_member_refused and retire_member_hosted_refused entries;
// docs/design/aweb-cli.md section 1.3). The member deletes
// its own workspace under its own certificate, the service's cleanup of that
// exact workspace is confirmed, and the team's controller revokes the
// certificate, with aw's retained receipt carrying a retry across each
// step. What the standing home changes (install 72a98e72):
//   - only this form is carried: there is no plain delete or leave;
//   - the selection is checked on the same locked reading the delete is
//     signed with, before any request, and refusals report the release;
//   - a fresh retirement verifies the certificate at the registry; revocation
//     uses the seat's team key or an explicit controller selector;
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

// releaseSubject is the selected resident or member a release names, from
// the home's own evidence; a value that cannot be read is empty.
type releaseSubject struct {
	Alias    string `json:"alias"`
	DID      string `json:"did"`
	StableID string `json:"stable_id"`
}

type retireTarget struct {
	WorkspaceID   string `json:"workspace_id"`
	CertificateID string `json:"certificate_id"`
}

type retireRelease struct {
	Effect   string         `json:"effect"`
	TeamID   string         `json:"team_id"`
	Subject  releaseSubject `json:"subject"`
	Target   retireTarget   `json:"target"`
	Outcome  string         `json:"outcome"`
	Code     string         `json:"code"`
	NextStep string         `json:"next_step"`
}

type workspaceRetireOutput struct {
	workspaceDeleteRecord
	Release retireRelease `json:"release"`
	// MemberKeyGone says that the member's own key is lost, so the
	// membership was ended, and the workspace released, without it.
	MemberKeyGone bool `json:"member_key_gone,omitempty"`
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
	// MemberRevoked records that the member cannot delete its own workspace:
	// the team refused it as revoked, since its machine was removed, or its
	// key is lost. The controller then ends the membership first, and a live
	// teammate releases the workspace once it is stale (aweb-aehv; Protocol
	// 5c68e09f).
	MemberRevoked bool `json:"member_revoked,omitempty"`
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
	var authority retirementAuthority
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
			if cmd.Flags().Changed("founder-home") && strings.TrimSpace(authority.founderHome) == "" {
				return usage("--founder-home must name the home holding the team's key")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeWorkspaceRetire(cmd.Context(), home, args[0], expect, teamServiceResolver, authority)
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
	cmd.Flags().StringVar(&authority.founderHome, "founder-home", "", "After cleanup, revoke with the team key the founding's home holds")
	cmd.Flags().BoolVar(&authority.keyHolder, "key-holder", false, "After cleanup, ask the holder of the team's key on another computer")
	cmd.MarkFlagsMutuallyExclusive("founder-home", "key-holder")
	return cmd
}

// maxRetirementReceiptBytes bounds a receipt read; aw's receipts are a few
// hundred bytes.
const maxRetirementReceiptBytes = 64 * 1024

// retirementAuthority selects who revokes after the seat's cleanup. By default
// retirement uses a team key already in the seat's home.
type retirementAuthority struct {
	founderHome string
	keyHolder   bool
}

func (a retirementAuthority) flags() []string {
	if a.founderHome != "" {
		return []string{"--founder-home", a.founderHome}
	}
	if a.keyHolder {
		return []string{"--key-holder"}
	}
	return nil
}

// retirement is one invocation: its exact inputs, what it reports, and where
// its receipt is.
type retirement struct {
	ctx                   context.Context
	home                  standinghome.Home
	workspaceID, expect   string
	resolver              awid.TXTResolver
	authority             retirementAuthority
	release               retireRelease
	retry                 string
	receiptPath, lockPath string
	// keyGone is that the member's own key is lost (loadMember).
	keyGone bool
}

// loadMember is the home's reading for this retirement. A member whose own
// key is lost is read without it, and noted: it signs nothing, so the
// retirement takes the way of a member the team refuses (releaseRevoked).
func (r *retirement) loadMember() (standinghome.SignedService, error) {
	signed, err := standinghome.LoadSignedService(r.home, "")
	var gone *standinghome.SigningKeyGoneError
	if errors.As(err, &gone) {
		r.keyGone = true
		return signed, nil
	}
	return signed, err
}

// executeWorkspaceRetire retires the home's own membership in its selected
// team: workspaceID must be the membership's workspace and expect its
// certificate. A confirmed retirement returns its result; a pending or
// unknown one returns its retained result with a *retainedResult; a refusal,
// or a cleanup not confirmed, returns a *refusal carrying its release. The
// answer echoes this invocation's own workspaceID and expect, as given.
func executeWorkspaceRetire(ctx context.Context, home standinghome.Home, workspaceID, expect string, resolver awid.TXTResolver, authority retirementAuthority) (workspaceRetireOutput, error) {
	r := &retirement{
		ctx: ctx, home: home, workspaceID: workspaceID, expect: expect, resolver: resolver, authority: authority,
		release: retireRelease{Effect: "retire_member", Target: retireTarget{WorkspaceID: workspaceID, CertificateID: expect}},
		retry:   retryCommand(home.Root, workspaceID, expect, authority.flags()...),
	}
	// A refusal reports the subject the home's reading names wherever that
	// reading can be made, locally: no request and no write.
	if local, err := r.loadMember(); err == nil {
		r.noteSubject(local)
	}
	if !workspaceIDPattern.MatchString(workspaceID) {
		return workspaceRetireOutput{}, r.refused("not_own_workspace", "%q is not a workspace ID; name this home's own workspace ID", workspaceID)
	}
	// The receipt and its lock are the home's records: each path is checked
	// as the home's other records are, before it is opened.
	identityHome := awconfig.IdentityHome{Root: home.Root}
	name := "retirements/" + strings.ToLower(workspaceID) + ".json"
	var err error
	if r.receiptPath, err = awconfig.IdentityHomePath(identityHome, name); err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "the retirement receipt: %v", err)
	}
	if r.lockPath, err = awconfig.IdentityHomePath(identityHome, name+".lock"); err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "the retirement receipt lock: %v", err)
	}
	switch _, err := os.Lstat(r.receiptPath); {
	case err == nil:
		return r.withKeyGone(r.resume())
	case !errors.Is(err, os.ErrNotExist):
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "the retirement receipt: %v", err)
	}
	return r.withKeyGone(r.fresh())
}

func (r *retirement) withKeyGone(out workspaceRetireOutput, err error) (workspaceRetireOutput, error) {
	out.MemberKeyGone = r.keyGone
	return out, err
}

func (r *retirement) refused(code, format string, args ...any) error {
	ref := refuse(code, format, args...)
	rel := r.release
	rel.Outcome, rel.Code = "refused", code
	ref.release = &rel
	return ref
}

// unconfirmed is a failure after the delete may have been sent: its outcome
// is unknown and the receipt is kept for the same command.
func (r *retirement) unconfirmed(code, format string, args ...any) error {
	ref := refuse(code, format, args...)
	ref.exit = 1
	rel := r.release
	rel.Outcome, rel.Code, rel.NextStep = "unknown", code, "Retain this identity home and its receipt and rerun: "+r.retry
	ref.release = &rel
	return ref
}

// checkSelection refuses, on the reading the delete is signed with, what this
// retirement may not do, and checks the namespace's _awid record still
// allows the binding's pin. It runs before any registry request or key
// evidence update. With needKey it also checks the locally held team key.
// noteSubject records the team and subject s names in the release.
func (r *retirement) noteSubject(s standinghome.SignedService) {
	r.release.TeamID = s.Team
	r.release.Subject = releaseSubject{Alias: s.Certificate.Alias, DID: s.Certificate.MemberDIDKey, StableID: strings.TrimSpace(s.Identity.StableID)}
}

func (r *retirement) checkSelection(s standinghome.SignedService, needKey bool) error {
	r.noteSubject(s)
	domain, team, err := awid.ParseTeamID(s.Team)
	if err != nil {
		return r.refused("certificate_binding_unavailable", "the selected team %q: %v", s.Team, err)
	}
	if hostedNamespace(domain) {
		return r.refused("certificate_binding_unavailable", "team %s is hosted: its exact retirement target and receipt are not proved for hosted teams", s.Team)
	}
	if awid.NormalizeIdentityScope(s.Identity.IdentityScope) == awid.IdentityModeGlobal || strings.TrimSpace(s.Identity.StableID) != "" {
		return r.refused("global_identity", "this home's identity is global; a global identity is retired by team-authorized removal")
	}
	membership := s.Workspace.Membership(s.Team)
	if membership == nil || !strings.EqualFold(strings.TrimSpace(membership.WorkspaceID), r.workspaceID) {
		return r.refused("not_own_workspace", "workspace %s is not this home's own workspace in %s", r.workspaceID, s.Team)
	}
	cert := s.Certificate
	if cert.CertificateID != r.expect || cert.Alias != strings.TrimSpace(membership.Alias) || awid.NormalizeIdentityScope(cert.IdentityScope) != awid.IdentityModeLocal {
		return r.refused("subject_mismatch", "certificate %s is not this local member's certificate in %s", r.expect, s.Team)
	}
	if needKey {
		key, err := standinghome.LoadTeamKey(r.home.Root, domain, team)
		if err != nil {
			return r.refused("controller_key_missing", "this home holds no usable team key for %s: %v", s.Team, err)
		}
		if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != cert.TeamDIDKey {
			return r.refused("controller_key_missing", "the team key this home holds for %s is not the key that issued its certificate", s.Team)
		}
	}
	if _, err := registrysel.CheckPin(r.ctx, r.resolver, domain, s.Registry); err != nil {
		return r.refused("certificate_binding_unavailable", "the registry pin of %s is not allowed: %v", s.Team, err)
	}
	return nil
}

// matchReceipt refuses a receipt that is not this exact member, workspace,
// certificate and pin of the selection; the receipt is kept.
func (r *retirement) matchReceipt(receipt retirementReceipt, s standinghome.SignedService) error {
	cert := s.Certificate
	if receipt.Version != retirementReceiptVersion || receipt.TeamID != s.Team || receipt.MemberDIDKey != cert.MemberDIDKey ||
		!strings.EqualFold(receipt.Delete.WorkspaceID, r.workspaceID) || receipt.Delete.Alias != cert.Alias ||
		receipt.CertificateID != r.expect || receipt.RegistryURL != s.Registry || (receipt.Revoked && !receipt.Delete.IdentityDeleted && !receipt.MemberRevoked) {
		return r.refused("retirement_receipt_unavailable", "the retirement receipt does not match this exact member, workspace, certificate and registry; it is kept, and the home's original binding is needed to retry")
	}
	return nil
}

// signedClient builds the team client the delete is signed with, refusing on
// its own reading before the client's first request.
func (r *retirement) signedClient(needKey bool, receipt *retirementReceipt) (*aweb.Client, standinghome.SignedService, error) {
	client, signed, err := signedTeamClient(r.ctx, r.home, "", func(s standinghome.SignedService) error {
		if err := r.checkSelection(s, needKey); err != nil {
			return err
		}
		if receipt != nil {
			return r.matchReceipt(*receipt, s)
		}
		return nil
	})
	if err != nil {
		var typed *refusal
		if errors.As(err, &typed) {
			return nil, standinghome.SignedService{}, err
		}
		return nil, standinghome.SignedService{}, r.refused("certificate_binding_unavailable", "the binding of this home could not be proved: %v", err)
	}
	return client, signed, nil
}

// member is signedClient, and for a member whose own key is lost the same
// checks on its reading, with no client.
func (r *retirement) member(needKey bool, receipt *retirementReceipt) (*aweb.Client, standinghome.SignedService, error) {
	if !r.keyGone {
		return r.signedClient(needKey, receipt)
	}
	signed, err := r.loadMember()
	if err != nil {
		return nil, standinghome.SignedService{}, r.refused("certificate_binding_unavailable", "the binding of this home could not be proved: %v", err)
	}
	if err := r.checkSelection(signed, needKey); err != nil {
		return nil, standinghome.SignedService{}, err
	}
	return nil, signed, nil
}

func (r *retirement) registryClient(pin string) (*awid.RegistryClient, error) {
	registry := awid.NewAWIDRegistryClient(nil, r.resolver)
	if err := registry.Resolver.TrustRegistryOrigin(pin); err != nil {
		return nil, r.refused("certificate_binding_unavailable", "%v", err)
	}
	return registry, nil
}

// fresh checks the seat and controller selection, then saves the prepared
// receipt under its lock before the seat signs its own delete, or, when its
// key is lost, before the controller ends its membership.
func (r *retirement) fresh() (workspaceRetireOutput, error) {
	needLocalKey := r.authority.founderHome == "" && !r.authority.keyHolder
	client, signed, err := r.member(needLocalKey, nil)
	if err != nil {
		return workspaceRetireOutput{}, err
	}
	cert, pin := signed.Certificate, signed.Registry
	domain, team, _ := awid.ParseTeamID(signed.Team)
	registry, err := r.registryClient(pin)
	if err != nil {
		return workspaceRetireOutput{}, err
	}
	// The key must be the team's current key, as the certificate's status at
	// the pin shows.
	status, err := registry.GetTeamCertificateStatus(r.ctx, pin, domain, team, cert.CertificateID)
	if err != nil {
		return workspaceRetireOutput{}, r.refused("certificate_binding_unavailable", "read certificate %s at %s: %v", cert.CertificateID, pin, err)
	}
	if status.TeamID != signed.Team || status.Status != "active" {
		return workspaceRetireOutput{}, r.refused("certificate_binding_unavailable", "the registry holds certificate %s as %s in %s", cert.CertificateID, status.Status, status.TeamID)
	}
	if status.TeamDIDKey != cert.TeamDIDKey {
		return workspaceRetireOutput{}, r.refused("controller_key_missing", "the certificate was not issued by %s's current key", signed.Team)
	}
	if r.authority.founderHome != "" {
		controller, closeController, err := r.founderController(r.authority.founderHome, domain, team, pin)
		if err != nil {
			return workspaceRetireOutput{}, r.refused("controller_key_missing", "check the founder's authority for %s: %v", signed.Team, err)
		}
		did := awid.ComputeDIDKey(controller.key.Public().(ed25519.PublicKey))
		closeController()
		if did != status.TeamDIDKey {
			return workspaceRetireOutput{}, r.refused("controller_key_missing", "the founder's team key is not %s's current key", signed.Team)
		}
	}

	// The receipt is serialized by aw's per-receipt lock; no request is made
	// under the standing home's lock.
	if err := os.MkdirAll(filepath.Dir(r.receiptPath), 0o700); err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "the retirement receipt directory: %v", err)
	}
	lock, err := awconfig.TryLockExclusive(r.lockPath)
	if err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "lock retirement receipt: %v; let the active retirement finish, then retry", err)
	}
	defer lock.Close()
	if _, err := os.Lstat(r.receiptPath); !errors.Is(err, os.ErrNotExist) {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "another retirement of workspace %s began meanwhile; rerun to resume it", r.workspaceID)
	}
	receipt := retirementReceipt{
		Version: retirementReceiptVersion, TeamID: signed.Team, CertificateID: cert.CertificateID,
		MemberDIDKey: cert.MemberDIDKey, RegistryURL: pin,
		Delete:        workspaceDeleteRecord{WorkspaceID: strings.ToLower(r.workspaceID), Alias: cert.Alias},
		MemberRevoked: r.keyGone,
	}
	if err := saveRetirementReceipt(r.receiptPath, receipt); err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "save the prepared retirement receipt: %v", err)
	}
	if r.keyGone {
		return r.releaseRevoked(registry, signed.Base, receipt)
	}
	if receipt, err = r.cleanup(client, receipt); errors.Is(err, errMemberRevoked) {
		return r.releaseRevoked(registry, signed.Base, receipt)
	} else if err != nil {
		return workspaceRetireOutput{}, err
	}
	return r.finish(registry, signed.Base, receipt)
}

// resume continues a retirement from its receipt, read under its lock as a
// record, checked with the pin against the home's reading before any
// request. After the confirmed cleanup only controller work remains, and no
// team client is built.
func (r *retirement) resume() (workspaceRetireOutput, error) {
	lock, err := awconfig.TryLockExclusive(r.lockPath)
	if err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "lock retirement receipt: %v; let the active retirement finish, then retry", err)
	}
	defer lock.Close()
	data, err := standinghome.ReadRecord(r.receiptPath, maxRetirementReceiptBytes)
	if err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "read the retirement receipt: %v; retain this identity home and repair it before retrying", err)
	}
	var receipt retirementReceipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "read the retirement receipt: %v; retain this identity home and repair it before retrying", err)
	}
	signed, err := r.loadMember()
	if err != nil {
		return workspaceRetireOutput{}, r.refused("certificate_binding_unavailable", "the binding of this home could not be proved: %v", err)
	}
	if err := r.checkSelection(signed, false); err != nil {
		return workspaceRetireOutput{}, err
	}
	if err := r.matchReceipt(receipt, signed); err != nil {
		return workspaceRetireOutput{}, err
	}
	registry, err := r.registryClient(signed.Registry)
	if err != nil {
		return workspaceRetireOutput{}, err
	}
	if r.keyGone && !receipt.Delete.IdentityDeleted && !receipt.MemberRevoked {
		// The key was lost after this retirement began.
		receipt.MemberRevoked = true
		if err := saveRetirementReceipt(r.receiptPath, receipt); err != nil {
			return workspaceRetireOutput{}, r.refused("retirement_receipt_unavailable", "save that this member cannot sign: %v", err)
		}
	}
	if receipt.MemberRevoked && !receipt.Delete.IdentityDeleted {
		return r.releaseRevoked(registry, signed.Base, receipt)
	}
	if !receipt.Delete.IdentityDeleted {
		client, _, err := r.signedClient(false, &receipt)
		if err != nil {
			return workspaceRetireOutput{}, err
		}
		if receipt, err = r.cleanup(client, receipt); errors.Is(err, errMemberRevoked) {
			return r.releaseRevoked(registry, signed.Base, receipt)
		} else if err != nil {
			return workspaceRetireOutput{}, err
		}
	}
	return r.finish(registry, signed.Base, receipt)
}

// cleanup sends the member's delete of its own workspace and records the
// confirmed cleanup of that exact workspace before any controller work.
func (r *retirement) cleanup(client *aweb.Client, receipt retirementReceipt) (retirementReceipt, error) {
	deleted, err := retireDeleteWorkspace(r.ctx, client, receipt.Delete.WorkspaceID)
	if awid.IsRevokedRefusal(err) {
		// The team refuses the member itself: nothing was deleted, and only
		// the controller and a live teammate can finish (releaseRevoked).
		receipt.MemberRevoked = true
		if err := saveRetirementReceipt(r.receiptPath, receipt); err != nil {
			return receipt, r.unconfirmed("retirement_receipt_unavailable", "save that the team refuses this member: %v", err)
		}
		return receipt, errMemberRevoked
	}
	if err != nil {
		return receipt, r.unconfirmed("workspace_cleanup_incomplete", "workspace cleanup is not confirmed: %v; the prepared receipt is kept", err)
	}
	if deleted == nil || !strings.EqualFold(deleted.WorkspaceID, receipt.Delete.WorkspaceID) || deleted.Alias != receipt.Delete.Alias || !deleted.IdentityDeleted {
		return receipt, r.unconfirmed("workspace_cleanup_incomplete", "workspace delete did not confirm cleanup of this exact member and workspace; the prepared receipt is kept")
	}
	receipt.Delete.DeletedAt = deleted.DeletedAt
	receipt.Delete.IdentityDeleted = true
	if err := saveRetirementReceipt(r.receiptPath, receipt); err != nil {
		return receipt, r.unconfirmed("retirement_receipt_unavailable", "save the confirmed workspace cleanup: %v", err)
	}
	if afterRetireCleanup != nil {
		afterRetireCleanup()
	}
	return receipt, nil
}

// retryCommand is this invocation as one shell command.
func retryCommand(homeRoot, workspaceID, expect string, authorityFlags ...string) string {
	args := []string{"aweb", "--identity-home", homeRoot, "workspace", "delete", workspaceID, "--retire-member", "--expect-certificate", expect}
	args = append(args, authorityFlags...)
	return shellCommand(append(args, "--json")...)
}

// shellCommand is argv as one shell command, each argument quoted as aw's
// formatShellCommand quotes it (cli/go/cmd/aw/run.go:433-449 at 8a93651be7).
func shellCommand(argv ...string) string {
	parts := make([]string, 0, len(argv))
	for _, arg := range argv {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

// shellQuote is aw's (run.go:441-449).
func shellQuote(arg string) string {
	if arg == "" {
		return "''"
	}
	if !strings.ContainsAny(arg, " \t\n'\"\\$`()[]{}*?<>|&;!") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'"'"'`) + "'"
}

// finish is aw's finishLocalControllerRevocation: after the
// confirmed cleanup only controller work remains. The certificate's status
// is read before the key is loaded, so a revocation the key holder completed
// confirms without a key here, and a new revocation is read back.
func (r *retirement) finish(registry *awid.RegistryClient, base string, receipt retirementReceipt) (workspaceRetireOutput, error) {
	ctx, path, retry := r.ctx, r.receiptPath, r.retry
	out := workspaceRetireOutput{workspaceDeleteRecord: receipt.Delete, Release: r.release}
	// The answer names this invocation's target, as given.
	out.WorkspaceID = r.workspaceID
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
	if status.TeamID != receipt.TeamID {
		return retained("unknown", retiredRevocationPending, unknown, "the registry answered for team %s instead of %s", status.TeamID, receipt.TeamID)
	}
	if status.Status != "revoked" {
		err := r.revoke(registry, base, domain, team, receipt, status.TeamDIDKey)
		if errors.Is(err, errRetireControllerMissing) {
			return retained("pending", retiredKeyHolderRequired,
				fmt.Sprintf("Retain this identity home and its receipt; the key holder of %s revokes certificate %s, then rerun: %s", receipt.TeamID, receipt.CertificateID, retry),
				"workspace was deleted but certificate revocation needs the team's key holder")
		}
		var waiting *refusal
		if errors.As(err, &waiting) && waiting.code == codeKeyHolderWaiting {
			return retained("pending", retiredKeyHolderRequired, unknown, "%v", err)
		}
		if err != nil {
			return retained("unknown", retiredRevocationPending, unknown, "workspace was deleted but certificate revocation is unconfirmed: %v", err)
		}
		if status, err = registry.GetTeamCertificateStatus(ctx, receipt.RegistryURL, domain, team, receipt.CertificateID); err != nil || status.TeamID != receipt.TeamID || status.Status != "revoked" {
			return retained("unknown", retiredRevocationPending, unknown, "the registry did not confirm certificate revocation: %v", err)
		}
	}
	receipt.Revoked = true
	if err := saveRetirementReceipt(path, receipt); err != nil {
		return retained("unknown", retiredRevocationPending, unknown, "certificate revocation was confirmed but saving its receipt failed: %v", err)
	}
	return confirmed()
}

func (r *retirement) founderController(home, domain, team, pin string) (teamController, func(), error) {
	source := founderTeamController(home, r.resolver)
	controller, _, closeController, err := source(r.ctx, domain, team)
	if err != nil {
		return teamController{}, nil, err
	}
	if !awid.SameRegistryOrigin(controller.pin, pin) {
		closeController()
		return teamController{}, nil, errors.New("the founder and seat name different team registries")
	}
	return controller, closeController, nil
}

var errRetireControllerMissing = errors.New("the team controller is unavailable in this home")

// revoke uses the selected authority after confirmed cleanup has been saved.
func (r *retirement) revoke(registry *awid.RegistryClient, base, domain, team string, receipt retirementReceipt, teamDIDKey string) error {
	founderHome := r.authority.founderHome
	if r.authority.keyHolder && r.keyGone {
		// The holder acts on the member's own signed request, which nothing
		// can make now. The founder in use here ends the membership of their
		// own domain's team themselves; anybody else leaves it to the holder.
		if founderHome = selectedFounderHome(domain); founderHome == "" {
			return errRetireControllerMissing
		}
	} else if r.authority.keyHolder {
		request := teamLeaveRequest{Team: team, Namespace: domain, CertificateID: receipt.CertificateID, Service: base}
		_, err := leaveByKeyHolderAt(r.ctx, r.home, request, r.resolver, receipt.RegistryURL, receipt.MemberDIDKey)
		return err
	}
	var key ed25519.PrivateKey
	if founderHome != "" {
		controller, closeController, err := r.founderController(founderHome, domain, team, receipt.RegistryURL)
		if err != nil {
			return err
		}
		defer closeController()
		key = controller.key
	} else {
		var err error
		key, err = standinghome.LoadTeamKey(r.home.Root, domain, team)
		if errors.Is(err, os.ErrNotExist) {
			return errRetireControllerMissing
		}
		if err != nil {
			return fmt.Errorf("read the team key: %w", err)
		}
	}
	if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != teamDIDKey {
		return errRetireControllerMissing
	}
	return retireRevokeCertificate(r.ctx, registry, receipt.RegistryURL, domain, team, receipt.CertificateID, key)
}

// selectedFounderHome is the founder home of the person in use here when they
// founded domain, else empty.
func selectedFounderHome(domain string) string {
	selection, err := personlocal.Selected()
	if err != nil || selection.Kind != "founder" || awconfig.NormalizeDomain(selection.Domain) != domain {
		return ""
	}
	return selection.Home
}

func saveRetirementReceipt(path string, receipt retirementReceipt) error {
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return awid.AtomicWriteFile(path, encoded)
}

// aw's results of a revocation (team_agent_retire.go:44-48).
const (
	certificateRevoked        = "revoked"
	certificateAlreadyRevoked = "already_revoked"
)

// revokeTeamCertificate is aw's revokeRegistryTeamCertificate (id_team.go:
// 2733-2780): a registry answer that the certificate is already revoked is a
// completed revocation, reported as already_revoked, and any other refusal,
// a 404 included, is an error.
func revokeTeamCertificate(ctx context.Context, registry *awid.RegistryClient, registryURL, domain, team, certificateID string, teamKey ed25519.PrivateKey) (string, error) {
	err := registry.RevokeCertificate(ctx, registryURL, domain, team, certificateID, teamKey)
	switch {
	case err == nil:
		return certificateRevoked, nil
	case registryReportsCertificateAlreadyRevoked(err):
		return certificateAlreadyRevoked, nil
	}
	return "", fmt.Errorf("revoke certificate: %w", err)
}

// revokeCertificate is revokeTeamCertificate for a caller that needs only
// whether the certificate is revoked.
func revokeCertificate(ctx context.Context, registry *awid.RegistryClient, registryURL, domain, team, certificateID string, teamKey ed25519.PrivateKey) error {
	_, err := revokeTeamCertificate(ctx, registry, registryURL, domain, team, certificateID, teamKey)
	return err
}

// registryReportsCertificateAlreadyRevoked is aw's: the registry's own
// already-revoked answer, not any 409. The registry client keeps a refusal's
// detail as its text, extracted from the registry's {"detail": ...}
// envelope (awid.parseRegistryError), so the detail is read as that text, or
// from the envelope when the body is still one.
func registryReportsCertificateAlreadyRevoked(err error) bool {
	status, ok := awid.HTTPStatusCode(err)
	if !ok || status != http.StatusConflict {
		return false
	}
	detail, ok := awid.HTTPErrorBody(err)
	if !ok {
		return false
	}
	var envelope struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal([]byte(detail), &envelope) == nil {
		detail = envelope.Detail
	}
	return strings.Contains(strings.ToLower(detail), "already revoked")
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
	sb.WriteString(fmt.Sprintf("Deleted workspace %s (%s)\n", termtext.Line(out.Alias), out.WorkspaceID))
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
