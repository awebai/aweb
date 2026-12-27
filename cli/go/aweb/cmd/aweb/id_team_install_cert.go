package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// id team install-cert and fetch-cert are aw's (id_team_install_cert.go and
// id_team.go:2471-2568 at 8a93651be7) on the standing home: a seat takes its
// own team certificate into its home once the registry shows it current, and
// records it and its membership as one credential update, as aw records them.
//
// What the standing home changes (install 62a28a1f):
//   - The registry is the home's recorded pin only (standinghome.AdmissionRegistry),
//     checked against the team namespace's _awid record; aw's --registry,
//     AWID_REGISTRY_URL and discovery are not carried.
//   - The update is written under the standing home's lock, the exclusive lock
//     on standing-home.json that every writer of the home holds
//     (docs/design/aweb-cli.md §3.1); aw's team-certificate-install.lock is not
//     taken.
//   - The encryption key is not set up or published here: that belongs to the
//     home's key owner.
//   - fetch-cert installs through install-cert's checks. A different
//     certificate already installed for the team is certificate_conflict
//     unless --force is given, as aw's fetch-cert refuses to overwrite by
//     default (docs/awid-sot.md:1240-1243); the replacement passes the same
//     checks and is written under the same lock.
//
// A new membership records no service; team connect fills it in. A
// rerun of the same certificate keeps the membership as it is.

type teamInstallCertOutput struct {
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	CertificateID string `json:"certificate_id"`
	DIDKey        string `json:"did_key"`
	DIDAW         string `json:"did_aw,omitempty"`
	IdentityHome  string `json:"identity_home"`
}

type teamFetchCertOutput struct {
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	CertificateID string `json:"certificate_id"`
	CertPath      string `json:"cert_path"`
}

type certificateInstallStatus string

const (
	certificateInstalled        certificateInstallStatus = "installed"
	certificateAlreadyInstalled certificateInstallStatus = "already_installed"
)

func newTeamInstallCertCmd() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "install-cert",
		Short: "Install an issued team certificate file into this identity home",
		Long: "Install an issued team membership certificate file into the explicit\n" +
			"--identity-home whose identity it names. The certificate is checked against\n" +
			"the home's pinned registry before anything is written; then `aweb workspace\n" +
			"connect` connects the home.\n\n" +
			"Running it again with the same certificate reports already_installed and\n" +
			"completes an install that was interrupted. Refusals, with their codes:\n" +
			"  certificate_invalid        the file is not a team certificate, or the registry reports\n" +
			"                             a status for it that aweb does not know\n" +
			"  member_mismatch            it names another key, did:aw or scope than the home's identity\n" +
			"  team_key_not_current       it is signed by a key that is not the team's current key\n" +
			"  certificate_bad_signature  its signature does not verify under that key\n" +
			"  certificate_revoked        the registry has revoked it\n" +
			"  certificate_unregistered   the registry does not hold it for this member\n" +
			"  certificate_conflict       the home holds another certificate for the team, or, for a\n" +
			"                             local identity, any membership of another team\n" +
			"  registry_unavailable       the registry could not be read; retrying may succeed",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(path) == "" {
				return usage("--certificate is required: the certificate file to install")
			}
			if flag := cmd.Flag("identity-home"); flag == nil || !flag.Changed {
				return usage("install-cert requires an explicit --identity-home: the home whose identity the certificate names")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamInstallCert(cmd.Context(), home, path, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, func(any) string {
				return fmt.Sprintf("Certificate %s for %s as %s %s in %s\n", out.CertificateID, out.TeamID, termtext.Line(out.Alias), out.Status, out.IdentityHome)
			})
		},
	}
	cmd.Flags().StringVar(&path, "certificate", "", "Certificate file to install")
	return cmd
}

func newTeamFetchCertCmd() *cobra.Command {
	var namespace, team, certificateID, registry, human, humanDomain, export, fetchBinding, subjectID string
	var force, requireSelected bool
	var ownerAct string
	cmd := &cobra.Command{
		Use:   "fetch-cert",
		Short: "Fetch and install this home's team certificate from its pinned registry",
		Long: "Fetch and install this home's team certificate from its pinned registry.\n\n" +
			"With --human DID --human-domain D, the self-held person on this machine reads\n" +
			"their own membership certificate, signing at a terminal, and installs it into\n" +
			"their record on this machine; no home is selected or written. With --export\n" +
			"FILE as well, it is written to the new FILE as a membership artifact instead,\n" +
			"and nothing is installed. An export that names no person reads as the selected\n" +
			"person, and without --cert-id takes the certificate they hold here for the team.\n\n" +
			"With --owner-act FILE and --export, the person is the owner of the act this\n" +
			"machine handed to the start that runs this command (docs/machine-act.md): the\n" +
			"act and the owner's membership are proved again, and nobody is asked." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("owner-act") {
				for _, flag := range []string{"human", "human-domain", "cert-id", "registry", "subject-id", "identity-home", "expected-binding-file", "force", "require-selected-person"} {
					if cmd.Flags().Changed(flag) {
						return usage("--owner-act does not take --%s: the person is the owner of the act", flag)
					}
				}
				if !cmd.Flags().Changed("export") {
					return usage("--owner-act needs --export FILE")
				}
				acts, err := machineActsOfThisMachine(teamServiceResolver)
				if err != nil {
					return err
				}
				out, err := acts.exportHandedMembership(cmd.Context(), ownerAct, namespace, team, export)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamExportCert)
			}
			if cmd.Flags().Changed("require-selected-person") {
				for _, flag := range []string{"subject-id", "identity-home", "expected-binding-file", "force"} {
					if cmd.Flags().Changed(flag) {
						return usage("--require-selected-person does not take --%s", flag)
					}
				}
				if !requireSelected || !cmd.Flags().Changed("human") || !cmd.Flags().Changed("human-domain") || !cmd.Flags().Changed("export") ||
					strings.TrimSpace(human) == "" || strings.TrimSpace(humanDomain) == "" || strings.TrimSpace(export) == "" {
					return usage("--require-selected-person requires explicit --human, --human-domain and --export")
				}
			}
			if cmd.Flags().Changed("subject-id") {
				for _, flag := range []string{"expected-binding-file", "human", "human-domain", "force", "registry"} {
					if cmd.Flags().Changed(flag) {
						return usage("--subject-id with --export does not take --%s", flag)
					}
				}
				if !cmd.Flags().Changed("identity-home") || !cmd.Flags().Changed("export") || !awid.RegisteredIDValid(subjectID) {
					return usage("--subject-id requires an exact registered agent DID, explicit --identity-home and private --export file")
				}
				home, err := selectedHome(cmd)
				if err != nil {
					return err
				}
				out, err := executeAgentTeamExportCert(cmd.Context(), home, namespace, team, certificateID, subjectID, export, &awid.NetTXTResolver{})
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamExportCert)
			}
			if cmd.Flags().Changed("expected-binding-file") {
				for _, name := range []string{"export", "human", "human-domain"} {
					if cmd.Flags().Changed(name) {
						return usage("--%s does not take --expected-binding-file: the guarded fetch is the bound seat's", name)
					}
				}
				return runGuardedFetch(cmd, fetchBinding, team, namespace, certificateID)
			}
			if cmd.Flags().Changed("export") {
				person, err := teamExportSelection(cmd, human, humanDomain, export, force)
				if err != nil {
					return err
				}
				var selected *exportedPerson
				if !cmd.Flags().Changed("human") && !cmd.Flags().Changed("human-domain") {
					if certificateID, selected, err = selectedExport(cmd.Context(), person, namespace, team, certificateID); err != nil {
						return err
					}
				}
				if requireSelected {
					selection, err := bindPersonExportSelection(person)
					if err != nil {
						return err
					}
					selected = selection
				}
				write := func(path string, data []byte) error { return atomicfile.WriteExclusive(path, data, 0o644) }
				out, err := executeTeamExportCert(cmd.Context(), person, namespace, team, certificateID, registry, export, &awid.NetTXTResolver{}, write)
				if err != nil {
					return err
				}
				out.Person = selected
				return printOutput(cmd, out, formatTeamExportCert)
			}
			if personRequested(cmd) {
				person, err := selectPerson(cmd, human, humanDomain)
				if err != nil {
					return err
				}
				out, err := executePersonInstallCert(cmd.Context(), person, namespace, team, certificateID, registry, force, &awid.NetTXTResolver{})
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamFetchCert)
			}
			if cmd.Flags().Changed("registry") {
				return usage("--registry is the team's registry a person was given with their certificate; it needs --human")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamFetchCert(cmd.Context(), home, namespace, team, certificateID, force, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamFetchCert)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "", "Namespace domain")
	cmd.Flags().StringVar(&team, "team", "", "Team name")
	cmd.Flags().StringVar(&certificateID, "cert-id", "", "Certificate ID to fetch")
	cmd.Flags().StringVar(&fetchBinding, "expected-binding-file", "", "A seat binding's fetch effect: install the seat's one admitted certificate, after its activation's checks")
	cmd.Flags().StringVar(&registry, "registry", "", "With --human, the team's registry, as the team's namespace record allows it")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing local certificate for the team")
	addPersonFlags(cmd, &human, &humanDomain, "Fetch")
	cmd.Flags().StringVar(&export, "export", "", "Write the person's membership to this new file instead of installing it")
	cmd.Flags().StringVar(&ownerAct, "owner-act", "", "With --export: the act this machine handed to a start, whose owner is the person")
	cmd.Flags().StringVar(&subjectID, "subject-id", "", "With --export and explicit --identity-home, export this exact registered agent's own current membership")
	cmd.Flags().BoolVar(&requireSelected, "require-selected-person", false, "Require the explicit person export to use the matching retained custody")
	return cmd
}

// teamExportSelection is the person an export reads as, with a checked file
// and no home selector, no --force and no stdout, refused before anything is
// read. executeTeamExportCert requires both person selectors.
func teamExportSelection(cmd *cobra.Command, human, humanDomain, export string, force bool) (*personSelection, error) {
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		return nil, usage("--export reads as the person --human selects; it takes no --identity-home")
	}
	if force {
		return nil, usage("--force does not apply to --export: the export never replaces a file")
	}
	if strings.TrimSpace(export) == "" || export == "-" {
		return nil, usage("--export needs a file to write: the membership is never written to stdout")
	}
	if _, err := checkExportPath(export); err != nil {
		return nil, err
	}
	return &personSelection{
		ID: human, Domain: humanDomain, Keychain: awconfig.HumanKeychain{},
		Prompt: awid.TerminalPassphrasePrompt(), Terminal: humanAtTerminal, Show: cmd.ErrOrStderr(),
	}, nil
}

// executeTeamInstallCert installs the certificate file at path into home.
func executeTeamInstallCert(ctx context.Context, home standinghome.Home, path string, resolver awid.TXTResolver) (teamInstallCertOutput, error) {
	cert, err := awid.LoadTeamCertificate(path)
	if err != nil {
		return teamInstallCertOutput{}, refuse("certificate_invalid", "%s is not a team certificate: %v", path, err)
	}
	return installTeamCertificate(ctx, home, cert, "install-cert", refuseReplacement, resolver)
}

// executeTeamFetchCert fetches certificate certificateID of domain/team from
// the home's pinned registry, signed with the home's key, and installs it;
// with force, in place of a different certificate the home holds for the
// team.
func executeTeamFetchCert(ctx context.Context, home standinghome.Home, domain, team, certificateID string, force bool, resolver awid.TXTResolver) (teamFetchCertOutput, error) {
	team = strings.ToLower(strings.TrimSpace(team))
	domain = awconfig.NormalizeDomain(domain)
	certificateID = strings.TrimSpace(certificateID)
	if team == "" {
		return teamFetchCertOutput{}, usage("--team is required")
	}
	if domain == "" {
		return teamFetchCertOutput{}, usage("--namespace is required")
	}
	if certificateID == "" {
		return teamFetchCertOutput{}, usage("--cert-id is required")
	}
	teamID := awid.BuildTeamID(domain, team)
	signingKey, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return teamFetchCertOutput{}, fmt.Errorf("load signing key: %w", err)
	}
	registry, pin, err := admissionRegistry(ctx, home, teamID, resolver)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	// The fetch checks the certificate current at this same registry
	// (awid FetchTeamCertificate); the one pin is carried to the commit,
	// which rechecks it under the lock.
	cert, err := registry.FetchTeamCertificate(ctx, pin, domain, team, certificateID, signingKey)
	if err != nil {
		return teamFetchCertOutput{}, currentCertificateRefusal(fmt.Errorf("fetch certificate: %w", err))
	}
	if strings.TrimSpace(cert.Team) != teamID || strings.TrimSpace(cert.CertificateID) != certificateID {
		return teamFetchCertOutput{}, fmt.Errorf("the registry returned certificate %s of %s, not %s of %s", cert.CertificateID, cert.Team, certificateID, teamID)
	}
	replacement := refuseReplacement
	if force {
		replacement = allowReplacement
	}
	member, err := checkCertificateMember(home, cert)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	if _, _, err := homeInstallStatus(home.Root, cert, replacement, "fetch-cert"); err != nil {
		return teamFetchCertOutput{}, err
	}
	status, target, err := commitTeamCertificate(home, cert, "fetch-cert", replacement, member, pin)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	return teamFetchCertOutput{
		Status:        string(status),
		TeamID:        teamID,
		Alias:         strings.TrimSpace(cert.Alias),
		CertificateID: strings.TrimSpace(cert.CertificateID),
		CertPath:      target.recorded,
	}, nil
}

// currentCertificateRefusal gives a current-certificate refusal from the
// registry client its typed code, as aw's install refusals carry it.
func currentCertificateRefusal(err error) error {
	var current *awid.CurrentTeamCertificateError
	if errors.As(err, &current) {
		return refuse(string(current.Code), "%v", err)
	}
	return err
}

// admissionRegistry is a client for the registry a certificate of teamID is
// admitted from into home, with the team namespace's _awid record checked to
// allow that pin before any request.
func admissionRegistry(ctx context.Context, home standinghome.Home, teamID string, resolver awid.TXTResolver) (*awid.RegistryClient, string, error) {
	domain, _, err := awid.ParseTeamID(teamID)
	if err != nil {
		return nil, "", refuse("certificate_invalid", "the certificate's team %q: %v", teamID, err)
	}
	pin, err := standinghome.AdmissionRegistry(home, teamID)
	if err != nil {
		return nil, "", err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return nil, "", err
	}
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(pin); err != nil {
		return nil, "", err
	}
	return registry, pin, nil
}

// installTeamCertificate is aw's installTeamCertificateFile: cert is installed
// when it is a current, registered certificate of its team for the home's
// identity, and refused with a coded error before anything is written
// otherwise. Only registry_unavailable is worth retrying unchanged. The
// decision is made read-only first, so a refused home is left exactly as it
// was, then again under the home's lock, with the member and the pin, so no
// other writer can slip in between the decision and the write.
func installTeamCertificate(ctx context.Context, home standinghome.Home, cert *awid.TeamCertificate, command string, replacement certificateReplacement, resolver awid.TXTResolver) (teamInstallCertOutput, error) {
	member, err := checkCertificateMember(home, cert)
	if err != nil {
		return teamInstallCertOutput{}, err
	}
	registry, pin, err := admissionRegistry(ctx, home, cert.Team, resolver)
	if err != nil {
		return teamInstallCertOutput{}, err
	}
	if _, _, err := homeInstallStatus(home.Root, cert, replacement, command); err != nil {
		return teamInstallCertOutput{}, err
	}
	if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: pin, Certificate: cert}); err != nil {
		return teamInstallCertOutput{}, currentCertificateRefusal(err)
	}
	status, _, err := commitTeamCertificate(home, cert, command, replacement, member, pin)
	if err != nil {
		return teamInstallCertOutput{}, err
	}
	return teamInstallCertOutput{
		Status: string(status), TeamID: cert.Team, Alias: cert.Alias, CertificateID: cert.CertificateID,
		DIDKey: member.didKey, DIDAW: member.didAW, IdentityHome: home.Root,
	}, nil
}

// certificateMember is the home's identity a certificate must name.
type certificateMember struct {
	didKey, didAW, scope string
}

// checkCertificateMember reads the home's identity and refuses
// member_mismatch unless cert names its key, did:aw and scope.
func checkCertificateMember(home standinghome.Home, cert *awid.TeamCertificate) (certificateMember, error) {
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return certificateMember{}, fmt.Errorf("load the identity in %s: %w", home.Root, err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return certificateMember{}, fmt.Errorf("load the signing key in %s: %w", home.Root, err)
	}
	member := certificateMember{didKey: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), didAW: identity.StableID, scope: identity.IdentityScope}
	if cert.MemberDIDKey != member.didKey || cert.MemberDIDAW != member.didAW || cert.IdentityScope != member.scope {
		return certificateMember{}, refuse("member_mismatch", "the certificate names member %s %s (%s), not this home's identity %s %s (%s)",
			cert.MemberDIDKey, cert.MemberDIDAW, cert.IdentityScope, member.didKey, member.didAW, member.scope)
	}
	return member, nil
}

// saveAdmittedTeamState writes teams.yaml; a variable, as aw's
// saveWorktreeWorkspaceTo is, so a test can interrupt the update between its
// two writes.
var saveAdmittedTeamState = awconfig.SaveTeamStateToIdentityHome

// saveAdmittedCertificate writes the certificate file; a variable for the
// same reason.
var saveAdmittedCertificate = awid.SaveTeamCertificate

// commitTeamCertificate is aw's: cert and its membership recorded in home as
// one credential update (awconfig.UpdateCredentials), here under the standing
// home's lock. Under the lock the member, the pin and the install decision
// are read again and must be those that were checked, before the update
// begins.
func commitTeamCertificate(home standinghome.Home, cert *awid.TeamCertificate, command string, replacement certificateReplacement, member certificateMember, pin string) (certificateInstallStatus, certificateTarget, error) {
	admissionAt := func() (string, error) { return standinghome.AdmissionRegistry(home, cert.Team) }
	return commitExpectedTeamCertificate(home, cert, command, replacement, member, pin, admissionAt, nil)
}

// commitExpectedTeamCertificate is commitTeamCertificate with expect, when
// given, checked inside the locked update against the exact file bytes
// being recorded; with expect, a member or registry that changed under the
// lock is a seat_binding_mismatch, the guarded install's refusal. admissionAt
// is where the certificate is admitted from, read again under the lock: it
// must still be pin.
func commitExpectedTeamCertificate(home standinghome.Home, cert *awid.TeamCertificate, command string, replacement certificateReplacement, member certificateMember, pin string, admissionAt func() (string, error), expect func(encoded []byte) error) (certificateInstallStatus, certificateTarget, error) {
	encoded, err := awid.EncodeTeamCertificateFile(cert)
	if err != nil {
		return "", certificateTarget{}, err
	}
	sum := sha256.Sum256(encoded)
	op := awconfig.CredentialOperation{Command: command, Intent: awconfig.CredentialIntent(map[string]any{
		"team_id": cert.Team, "certificate_id": cert.CertificateID, "certificate_sha256": hex.EncodeToString(sum[:])})}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		return "", certificateTarget{}, fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	var status certificateInstallStatus
	var target certificateTarget
	if err := awconfig.UpdateCredentials(home.Root, op, func(begin func() error) error {
		current, err := checkCertificateMember(home, cert)
		if err != nil {
			var refused *refusal
			if expect != nil && errors.As(err, &refused) && refused.code == "member_mismatch" {
				return seatBindingMismatch("the identity of %s changed while installing; nothing was installed: %s", filepath.ToSlash(home.Root), refused.message)
			}
			return err
		}
		if current != member {
			if expect != nil {
				return seatBindingMismatch("the identity of %s changed while installing; nothing was installed", filepath.ToSlash(home.Root))
			}
			return fmt.Errorf("the identity of %s changed while installing; install again", filepath.ToSlash(home.Root))
		}
		recheck, err := admissionAt()
		if err != nil {
			if expect != nil && standinghome.CrossedRegistry(err) {
				return seatBindingMismatch("the records of %s disagree on %s's registry while installing: %v", filepath.ToSlash(home.Root), cert.Team, err)
			}
			return err
		}
		if recheck != pin {
			if expect != nil {
				return seatBindingMismatch("the registry of %s changed while installing; nothing was installed", filepath.ToSlash(home.Root))
			}
			return fmt.Errorf("the registry of %s changed while installing; install again", filepath.ToSlash(home.Root))
		}
		if expect != nil {
			if err := expect(encoded); err != nil {
				return err
			}
		}
		if status, target, err = homeInstallStatus(home.Root, cert, replacement, command); err != nil {
			return err
		}
		return recordTeamCertificate(home.Root, cert, target, pin, status, begin)
	}); err != nil {
		return "", certificateTarget{}, credentialUpdateError(err)
	}
	return status, target, nil
}

// credentialUpdateError gives a refused credential update its code.
func credentialUpdateError(err error) error {
	for _, refused := range []error{awconfig.ErrCredentialUpdateIncomplete, awconfig.ErrCredentialUpdateUnpublished} {
		if errors.Is(err, refused) {
			return refuse(refused.Error(), "%v", err)
		}
	}
	return err
}

// certificateReplacement says whether an install may overwrite a different
// certificate the home holds for the team.
type certificateReplacement uint8

const (
	refuseReplacement certificateReplacement = iota
	// allowReplacement is aw's fetch-cert --force.
	allowReplacement
)

// homeInstallStatus is aw's, at the team's one verified certificate target:
// installed when home holds no certificate for cert's team, already_installed
// when it holds exactly cert, and certificate_conflict when it holds another
// certificate for the team, unless replacement allows overwriting it, as
// aw's fetch-cert --force does, or, for a local identity, any trace of
// another team. A certificate for another team at the target is a conflict
// even with --force, and an unreadable one is replaced only with --force,
// within the target. It returns the target the decision was made at.
func homeInstallStatus(home string, cert *awid.TeamCertificate, replacement certificateReplacement, command string) (certificateInstallStatus, certificateTarget, error) {
	target, err := certificateTargetFor(home, cert.Team)
	if err != nil {
		return "", certificateTarget{}, err
	}
	if cert.IdentityScope == awid.IdentityModeLocal {
		if err := localHomeOfOtherTeam(home, cert.Team, target); err != nil {
			return "", certificateTarget{}, err
		}
	}
	existing, err := awid.LoadTeamCertificate(target.stored)
	switch {
	case os.IsNotExist(err):
		return certificateInstalled, target, nil
	case err != nil && replacement == allowReplacement:
		return certificateInstalled, target, nil
	case err != nil:
		return "", certificateTarget{}, refuse("certificate_conflict", "%s holds a certificate for %s that cannot be read: %v", home, cert.Team, err)
	}
	if strings.TrimSpace(existing.Team) != cert.Team {
		return "", certificateTarget{}, refuse("certificate_conflict", "%s holds a certificate for team %s where its membership in %s names one", home, existing.Team, cert.Team)
	}
	same, err := sameTeamCertificate(existing, cert)
	if err != nil {
		return "", certificateTarget{}, err
	}
	if !same {
		if replacement == allowReplacement {
			return certificateInstalled, target, nil
		}
		hint := ""
		if command == "fetch-cert" {
			hint = "; use --force to overwrite it"
		}
		return "", certificateTarget{}, refuse("certificate_conflict", "%s already holds certificate %s for %s%s", home, existing.CertificateID, cert.Team, hint)
	}
	return certificateAlreadyInstalled, target, nil
}

// sameDestination reports whether a and b name one file: the same path, or,
// when both exist, the same file as the filesystem identifies it (os.SameFile
// on the entries themselves, links not followed), so two spellings of one
// file on a case-insensitive volume, or two hard links, are one destination.
// A path with no file there cannot be another existing file.
func sameDestination(a, b string) (bool, error) {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true, nil
	}
	infoA, err := os.Lstat(a)
	if os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	infoB, err := os.Lstat(b)
	if os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return os.SameFile(infoA, infoB), nil
}

// certificateTarget is where home keeps one team's certificate: recorded is
// the cert_path as teams.yaml spells it, kept on a rerun, and stored the file
// it names.
type certificateTarget struct {
	recorded, stored string
}

// certificateTargetFor resolves, once, where home keeps team's certificate:
// the cert_path its membership records, read as aw's stored-path reader reads
// it (helpers.go:712-733), or for a team with no recorded membership the
// path install chooses. The file must be one certificate under team-certs/,
// the layout's place for team certificates (docs/design/aweb-cli.md §3.1),
// and no other membership's file, as the filesystem identifies files: a
// recorded pointer never sends an install onto another record of the home.
func certificateTargetFor(home, team string) (certificateTarget, error) {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil && !os.IsNotExist(err) {
		return certificateTarget{}, refuse("certificate_conflict", "%s holds team memberships that cannot be read: %v", home, err)
	}
	recorded := awconfig.TeamCertificateRelativePath(team)
	if state != nil {
		if membership := state.Membership(team); membership != nil && strings.TrimSpace(membership.CertPath) != "" {
			recorded = strings.TrimSpace(membership.CertPath)
		}
	}
	identityHome := awconfig.IdentityHome{Root: home}
	stored, err := awconfig.IdentityHomeStoredPath(identityHome, recorded)
	if err != nil {
		return certificateTarget{}, refuse("certificate_conflict", "%s records a certificate path for %s that cannot be used: %v", home, team, err)
	}
	if filepath.Dir(stored) != filepath.Join(home, "team-certs") {
		return certificateTarget{}, refuse("certificate_conflict", "%s records a certificate path for %s outside team-certs", home, team)
	}
	if state != nil {
		for _, membership := range state.Memberships {
			if membership.TeamID == team {
				continue
			}
			theirs, err := awconfig.IdentityHomeStoredPath(identityHome, membership.CertPath)
			if err != nil {
				continue
			}
			same, err := sameDestination(theirs, stored)
			if err != nil {
				return certificateTarget{}, refuse("certificate_conflict", "%s holds team certificates that cannot be read: %v", home, err)
			}
			if same {
				return certificateTarget{}, refuse("certificate_conflict", "%s records the certificate path for %s that its membership in %s uses", home, team, membership.TeamID)
			}
		}
	}
	return certificateTarget{recorded: recorded, stored: stored}, nil
}

// localHomeOfOtherTeam is aw's: a local identity belongs to exactly one team,
// so a home holding any membership or certificate of another team is
// refused.
func localHomeOfOtherTeam(home, team string, target certificateTarget) error {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil && !os.IsNotExist(err) {
		return refuse("certificate_conflict", "%s holds team memberships that cannot be read: %v", home, err)
	}
	if state != nil {
		for _, membership := range state.Memberships {
			if membership.TeamID != team {
				return refuse("certificate_conflict", "%s is a local identity of team %s; a local identity belongs to one team", home, membership.TeamID)
			}
		}
	}
	dir := filepath.Join(home, "team-certs")
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return refuse("certificate_conflict", "%s holds team certificates that cannot be read: %v", home, err)
	}
	// The team's own certificate is one directory entry: a spelling of that
	// entry in another case names it, but a second entry for the same file
	// (a hard link) would keep the old certificate under that name after a
	// renewal, so it is refused before anything is written.
	ownEntries := 0
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		own, err := sameDestination(path, target.stored)
		if err != nil {
			return refuse("certificate_conflict", "%s holds team certificates that cannot be read: %v", home, err)
		}
		if own {
			if ownEntries++; ownEntries > 1 {
				return refuse("certificate_conflict", "%s holds the certificate for %s under more than one name; a team has one certificate file", home, team)
			}
			continue
		}
		// The atomic writer's staging file, left by an interrupted install,
		// is no team's certificate.
		if staging, err := standinghome.IsStagingFile(path); err != nil {
			return refuse("certificate_conflict", "%s holds team certificates that cannot be read: %v", home, err)
		} else if staging {
			continue
		}
		return refuse("certificate_conflict", "%s holds team certificate %s of another team; a local identity belongs to one team", home, entry.Name())
	}
	return nil
}

// sameTeamCertificate reports whether a and b are the same signed
// certificate, byte for byte.
func sameTeamCertificate(a, b *awid.TeamCertificate) (bool, error) {
	return personmembership.SameCertificate(a, b)
}

// recordTeamCertificate is aw's: it saves cert at target unless status is
// already_installed and records the team membership, calling begin before its
// first change. Recording again completes an install that was interrupted;
// when the membership is already recorded it changes nothing.
func recordTeamCertificate(home string, cert *awid.TeamCertificate, target certificateTarget, registryURL string, status certificateInstallStatus, begin func() error) error {
	if status == certificateAlreadyInstalled && membershipRecorded(home, cert, target, registryURL) {
		return nil
	}
	if err := begin(); err != nil {
		return err
	}
	if status != certificateAlreadyInstalled {
		if err := saveAdmittedCertificate(target.stored, cert); err != nil {
			return err
		}
	}
	return upsertTeamMembership(home, cert, target.recorded, registryURL)
}

// membershipRecorded is aw's: whether home already records cert's team
// membership at registryURL.
func membershipRecorded(home string, cert *awid.TeamCertificate, target certificateTarget, registryURL string) bool {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil {
		return false
	}
	membership := state.Membership(cert.Team)
	return membership != nil && membership.CertPath == target.recorded && membership.RegistryURL == registryURL
}

// upsertTeamMembership is aw's upsertAcceptedTeamMembershipState
// (team_membership_record.go:111-156): a reinstallation keeps the
// membership's service, registry, team key evidence and JoinedAt, and the
// membership is made active only when the home has no active team. aw's
// operator registry origin, which follows aw's command line and environment,
// is not recorded.
func upsertTeamMembership(home string, cert *awid.TeamCertificate, certPath, registryURL string) error {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if state == nil {
		state = &awconfig.TeamState{}
	}
	awebURL := ""
	var keyEvidence *awid.TeamKeyEvidence
	joinedAt := strings.TrimSpace(cert.IssuedAt)
	if existing := state.Membership(cert.Team); existing != nil {
		if strings.TrimSpace(registryURL) == "" {
			registryURL = strings.TrimSpace(existing.RegistryURL)
		}
		awebURL = strings.TrimSpace(existing.AwebURL)
		if existing.TeamKey != nil && existing.TeamKey.DIDKey == cert.TeamDIDKey {
			keyEvidence = existing.TeamKey
		}
		if strings.TrimSpace(existing.JoinedAt) != "" {
			joinedAt = strings.TrimSpace(existing.JoinedAt)
		}
	}
	state.AddMembership(awconfig.TeamMembership{
		TeamKey: keyEvidence,
		TeamID:  strings.TrimSpace(cert.Team), Alias: strings.TrimSpace(cert.Alias),
		CertPath: certPath, JoinedAt: joinedAt,
		RegistryURL: strings.TrimSpace(registryURL), AwebURL: awebURL,
	})
	if strings.TrimSpace(state.ActiveTeam) == "" {
		state.ActiveTeam = strings.TrimSpace(cert.Team)
	}
	return saveAdmittedTeamState(home, state)
}

// formatTeamFetchCert is aw's (id_team_format.go:78-87).
func formatTeamFetchCert(v any) string {
	out := v.(teamFetchCertOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Team:        %s\n", out.TeamID))
	sb.WriteString(fmt.Sprintf("Name:        %s\n", termtext.Line(out.Alias)))
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	sb.WriteString(fmt.Sprintf("Path:        %s\n", out.CertPath))
	return sb.String()
}
