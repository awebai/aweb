package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// teamExportCertOutput is a person's exported membership.
type teamExportCertOutput struct {
	Status            string `json:"status"`
	TeamID            string `json:"team_id"`
	CertificateID     string `json:"certificate_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	ExportPath        string `json:"export_path"`
	// Person is the selected person an export naming none read as.
	Person *exportedPerson `json:"person,omitempty"`
}

// exportedPerson is the retained selected person: FounderHome is the home
// that holds the team's key, when their founding's home does.
type exportedPerson struct {
	ID          string `json:"did_aw"`
	Domain      string `json:"domain"`
	RegistryURL string `json:"registry_url"`
	FounderHome string `json:"founder_home,omitempty"`
	HostedTeam  bool   `json:"hosted_team,omitempty"`
}

func bindPersonExportSelection(p *personSelection) (*exportedPerson, error) {
	selection, err := personlocal.Selected()
	if err != nil {
		return nil, refuse("selected_person_mismatch", "Select the explicit owner before exporting their membership.")
	}
	if err := personlocal.CheckSelection(selection, strings.TrimSpace(p.ID), awconfig.NormalizeDomain(p.Domain)); err != nil {
		return nil, err
	}
	p.retained = &selection
	return &exportedPerson{ID: selection.ID, Domain: selection.Domain, RegistryURL: selection.Registry}, nil
}

// selectedExport makes p the retained selected person and answers them, with
// the certificate of domain/team their record on this machine holds when
// certificateID names none.
func selectedExport(ctx context.Context, p *personSelection, domain, team, certificateID string) (string, *exportedPerson, error) {
	selection, err := personlocal.Selected()
	if err != nil {
		return "", nil, err
	}
	p.ID, p.Domain = selection.ID, selection.Domain
	person := &exportedPerson{ID: selection.ID, Domain: selection.Domain, RegistryURL: selection.Registry}
	team, domain = strings.ToLower(strings.TrimSpace(team)), awconfig.NormalizeDomain(domain)
	// A founder home holds its admin team's key, and those of the teams it
	// created (orgcreate).
	if selection.Kind == "founder" && team != "" && domain == awconfig.NormalizeDomain(selection.Domain) {
		held := team == "admin"
		if !held {
			if held, err = standinghome.TeamKeyExists(selection.Home, domain, team); err != nil {
				return "", nil, err
			}
		}
		if held {
			person.FounderHome = selection.Home
		}
	}
	// A hosted service holds the keys of the teams of the organisations it
	// made.
	person.HostedTeam = founderauth.MadeAtService(selection, domain)
	// A missing team or namespace is executeTeamExportCert's to refuse.
	if strings.TrimSpace(certificateID) != "" || team == "" || domain == "" {
		return certificateID, person, nil
	}
	// A person whose key the service holds has no record here: the service
	// gives their certificate (heldTeamExport).
	kept, err := byCustody(ctx, p, nil, func(servedPerson) (string, error) { return "", nil }, func() (string, error) {
		return ownCertificateID(selection, awid.BuildTeamID(domain, team))
	})
	if err != nil {
		return "", nil, err
	}
	return kept, person, nil
}

// ownCertificateID is the certificate of teamID that selection's record on
// this machine holds.
func ownCertificateID(selection personlocal.Selection, teamID string) (string, error) {
	selected, err := loadHumanParent(awconfig.NormalizeDomain(selection.Domain), selection.ID)
	if err != nil {
		return "", err
	}
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return "", err
	}
	return membership.cert.CertificateID, nil
}

func formatTeamExportCert(v any) string {
	out := v.(teamExportCertOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Team:        %s\n", out.TeamID))
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	sb.WriteString(fmt.Sprintf("SHA-256:     %s\n", out.CertificateSHA256))
	sb.WriteString(fmt.Sprintf("Path:        %s\n", out.ExportPath))
	return sb.String()
}

// executeTeamExportCert is `fetch-cert --human DID --human-domain D --export
// FILE`: the self-held person's member read of their own certificate
// certificateID of domain/team (fetchPersonCertificate), written to path as
// the membership artifact, with nothing installed and no home written. A
// person whose key their service holds is given it there (heldTeamExport). It is
// runHumanFetchCert's read (cmd/aw/human_participation.go:338-404) without
// its install. The file is created exclusively, by write.
func executeTeamExportCert(ctx context.Context, p *personSelection, domain, team, certificateID, registry, path string, resolver awid.TXTResolver, write func(string, []byte) error) (teamExportCertOutput, error) {
	return byCustody(ctx, p, resolver, func(held servedPerson) (teamExportCertOutput, error) {
		return heldTeamExport(ctx, held.signIn, held.selection, domain, team, certificateID, registry, path, resolver, write)
	}, func() (teamExportCertOutput, error) {
		return ownTeamExport(ctx, p, domain, team, certificateID, registry, path, resolver, write)
	})
}

// ownTeamExport is executeTeamExportCert with the key on this computer.
func ownTeamExport(ctx context.Context, p *personSelection, domain, team, certificateID, registry, path string, resolver awid.TXTResolver, write func(string, []byte) error) (teamExportCertOutput, error) {
	request, err := checkMembershipRequest(domain, team, certificateID, registry)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	if strings.TrimSpace(p.ID) == "" || awconfig.NormalizeDomain(p.Domain) == "" {
		return teamExportCertOutput{}, usage("--export needs both --human and --human-domain: it reads as that person")
	}
	path, err = checkExportPath(path)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	fetched, err := fetchPersonCertificate(ctx, p, request, "export membership certificate "+request.certificateID+" of "+request.teamID, resolver)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	return writePersonMembershipHandback(p, request, fetched, path, write)
}

func writePersonMembershipHandback(p *personSelection, request membershipRequest, fetched *personCertificate, path string, write func(string, []byte) error) (teamExportCertOutput, error) {
	sum := sha256.Sum256([]byte(fetched.header))
	handback := awid.MembershipHandback{RegistryURL: fetched.registry, TeamID: request.teamID, CertificateID: request.certificateID, CertificateSHA256: hex.EncodeToString(sum[:]), Certificate: fetched.header}
	raw, err := exportArtifact(handback)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	// The passphrase prompt and the registry read lie between the file's
	// first check and its write, so it is checked again.
	if _, err := checkExportPath(path); err != nil {
		return teamExportCertOutput{}, err
	}
	writeChecked := func() error {
		if err := write(path, raw); err != nil {
			return exportWriteRefusal(path, raw, err)
		}
		return nil
	}
	if p.retained == nil {
		err = writeChecked()
	} else {
		err = personlocal.WithRetainedSelection(*p.retained, writeChecked)
	}
	if err != nil {
		return teamExportCertOutput{}, err
	}
	return teamExportCertOutput{Status: "exported", TeamID: request.teamID, CertificateID: request.certificateID, CertificateSHA256: handback.CertificateSHA256, ExportPath: path}, nil
}

// membershipRequest is the certificate a person's fetch-cert names, and the
// team's registry when the person was given it with the certificate.
type membershipRequest struct {
	domain, team, teamID, certificateID string
	registry                            string
}

func checkMembershipRequest(domain, team, certificateID, registry string) (membershipRequest, error) {
	request, err := membershipTarget(domain, team, registry)
	if err != nil {
		return membershipRequest{}, err
	}
	if request.certificateID = strings.TrimSpace(certificateID); request.certificateID == "" {
		return membershipRequest{}, usage("--cert-id is required")
	}
	return request, nil
}

// membershipTarget is the team a read of a membership names, and the
// registry given for it, canonical. It names no certificate.
func membershipTarget(domain, team, registry string) (membershipRequest, error) {
	team = strings.ToLower(strings.TrimSpace(team))
	domain = awconfig.NormalizeDomain(domain)
	if team == "" {
		return membershipRequest{}, usage("--team is required")
	}
	if domain == "" {
		return membershipRequest{}, usage("--namespace is required")
	}
	request := membershipRequest{domain: domain, team: team, teamID: awid.BuildTeamID(domain, team)}
	if registry = strings.TrimSpace(registry); registry != "" {
		canonical, err := awid.CanonicalRegistryServerOrigin(registry)
		if err != nil {
			return membershipRequest{}, usage("--registry: %v", err)
		}
		request.registry = canonical
	}
	return request, nil
}

// teamRegistryFor is the registry of domain's teams for a reader who has no
// installed membership that pins it: the one the domain's _awid record
// names, read from the given registry, or from the reader's own when none
// is given. A given registry the domain does not name is refused.
func teamRegistryFor(ctx context.Context, resolver awid.TXTResolver, domain, given, own string) (string, error) {
	from := given
	if from == "" {
		from = own
	}
	pin, err := registrysel.DomainRegistry(ctx, resolver, domain, from)
	if err != nil {
		return "", err
	}
	if given != "" && !awid.SameRegistryOrigin(given, pin) {
		return "", fmt.Errorf("%s names the registry %s, not the given %s", awid.AWIDTXTName(domain), pin, given)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return "", err
	}
	return pin, nil
}

// personCertificate is a person's member read of their own certificate: the
// person as selected, the team's registry it was read at, and the
// certificate as decoded and as the registry returned it.
type personCertificate struct {
	selected *humanParent
	registry string
	cert     *awid.TeamCertificate
	header   string
}

// fetchPersonCertificate is the self-held person's member read of their own
// certificate request.certificateID, described to them as operation.
//
// The person is selected as the issuer commands select them: at a terminal
// (humanAtTerminal), then their record and installed chain read without the
// person's lock (loadHumanParent). The record's pin must be the registry the
// person's own domain's _awid record allows. The certificate is read at the
// team's registry: the one the team namespace's _awid record names, else the
// registry the person was given with the certificate, else the person's pin,
// as registrysel.DomainRegistry chooses it. A given registry the record does
// not name is refused. A person whose ID another
// namespace issued, at another registry, so reads their team's certificate
// where the team key registered it (docs/id-certificates.md:220-222, R3).
// The member read is signed through the person's signing session as the
// record's key, and the record and chain are read again after the passphrase
// prompt, before the signature is used. The returned certificate must name the person, at that
// key, globally, in the team.
func fetchPersonCertificate(ctx context.Context, p *personSelection, request membershipRequest, operation string, resolver awid.TXTResolver) (*personCertificate, error) {
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return nil, err
	}
	defer custody.close()
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return nil, err
	}
	record := selected.record
	pin := strings.TrimSpace(record.RegistryURL)
	if pin == "" {
		return nil, usage("human %s records no registry, so its membership cannot be read", record.StableID)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, personDomain, pin); err != nil {
		return nil, err
	}
	teamRegistry, err := teamRegistryFor(ctx, resolver, request.domain, request.registry, pin)
	if err != nil {
		return nil, err
	}
	registry, err := registrysel.Client(resolver, teamRegistry)
	if err != nil {
		return nil, err
	}

	session, err := custody.session(p, selected)
	if err != nil {
		return nil, err
	}
	session.operation = operation
	session.watchSignals()
	defer session.close()
	cert, header, err := registry.FetchTeamCertificateHeaderWithSigner(ctx, teamRegistry, request.domain, request.team, request.certificateID, record.DIDKey, personSigner(session, personDomain, selected))
	if err != nil {
		return nil, currentCertificateRefusal(fmt.Errorf("fetch certificate: %w", err))
	}
	if err := checkPersonCertificate(cert, request.teamID, record); err != nil {
		return nil, err
	}
	if cert.CertificateID != request.certificateID {
		return nil, refuse("member_mismatch", "the registry returned certificate %s of %s, not %s", cert.CertificateID, cert.Team, request.certificateID)
	}
	return &personCertificate{selected: selected, registry: teamRegistry, cert: cert, header: header}, nil
}

// checkPersonCurrent verifies the person's installed chain as a current
// human's at pin, under the person's own domain's _awid record.
func checkPersonCurrent(ctx context.Context, resolver awid.TXTResolver, personDomain, pin string, selected *humanParent) error {
	record := selected.record
	status, err := pinnedStatus(ctx, resolver, personDomain, pin)
	if err != nil {
		return err
	}
	subject := awid.IDChainSubject{ID: record.StableID, DIDKey: record.DIDKey}
	verdict := awid.VerifyIDChain(selected.chain, subject, status.IDChainEvidence(ctx, selected.chain, subject, personDomain), personDomain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		err := fmt.Errorf("human %s is not current at %s: %s", record.StableID, pin, verdict.Reason)
		if verdict.IdentityValid != nil {
			return &personNotCurrent{err}
		}
		return err
	}
	if verdict.Kind == nil || *verdict.Kind != "human" {
		return fmt.Errorf("human %s's chain is not a human's", record.StableID)
	}
	return nil
}

// personNotCurrent is the registry's answer that a person is not current,
// apart from a registry that could not say.
type personNotCurrent struct{ error }

// checkPersonCertificate requires cert to name the person, at the record's
// key, globally, in teamID.
func checkPersonCertificate(cert *awid.TeamCertificate, teamID string, record *awconfig.HumanRecord) error {
	return personMembershipRefusal(personmembership.CheckCertificate(cert, teamID, record.StableID, record.DIDKey))
}

// personSigner signs through the person's session and, since a signature may
// wait on the passphrase prompt, reads the person's selection again after it,
// before the signature is used.
func personSigner(session *humanSigningSession, personDomain string, selected *humanParent) awid.InteractiveSigner {
	return func(payload []byte, description string) (string, []byte, error) {
		key, signature, err := session.sign(payload, description)
		if err != nil {
			return "", nil, err
		}
		if err := personUnchanged(personDomain, selected); err != nil {
			return "", nil, err
		}
		return key, signature, nil
	}
}

// personUnchanged requires the person's record and installed chain to be the
// ones selected.
func personUnchanged(personDomain string, selected *humanParent) error {
	current, err := loadHumanParent(personDomain, selected.record.StableID)
	if err != nil {
		return fmt.Errorf("human %s changed after it was selected: %w", selected.record.StableID, err)
	}
	if !reflect.DeepEqual(current.record, selected.record) || !reflect.DeepEqual(current.chain, selected.chain) {
		return fmt.Errorf("human %s changed after it was selected; its signature was not used", selected.record.StableID)
	}
	return nil
}

func personOutput(p *personSelection) io.Writer {
	if p.Show == nil {
		return os.Stderr
	}
	return p.Show
}

// exportArtifact is the membership artifact the export writes, only if its
// own preflight reads it: the certificate field, kept as the registry
// returned it, at most awid.MaxTeamCertificateHeaderBytes, the whole at most
// membershipHandbackMaxBytes with its LF, and parsed by the preflight's
// reader.
func exportArtifact(h awid.MembershipHandback) ([]byte, error) {
	if len(h.Certificate) > awid.MaxTeamCertificateHeaderBytes {
		return nil, refuse("export_too_large", "the certificate field is %d bytes, more than %d", len(h.Certificate), awid.MaxTeamCertificateHeaderBytes)
	}
	raw := encodeMembershipHandback(h)
	if len(raw) > membershipHandbackMaxBytes {
		return nil, refuse("export_too_large", "the membership artifact is %d bytes, more than %d", len(raw), membershipHandbackMaxBytes)
	}
	if _, err := parseMembershipHandback(raw); err != nil {
		return nil, refuse("export_invalid", "the membership artifact is not one its preflight reads: %v", err)
	}
	return raw, nil
}

// checkExportPath is the export's file as one absolute path, the exact value
// checked, written, read back and reported. It is one the exclusive writer
// may create without following a link: no .. segment, which the absolute
// form would clean away though the writer would resolve it through a link,
// no existing component of its path a link, with no exception, and the file
// itself absent or a regular file, the strict checked-output policy
// attachment output uses (pathpreflight).
func checkExportPath(path string) (string, error) {
	for _, segment := range strings.Split(filepath.ToSlash(path), "/") {
		if segment == ".." {
			return "", refuse("export_path", "--export %s has a .. segment; name the file without one", path)
		}
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", refuse("export_path", "--export %s: %v", path, err)
	}
	if err := pathpreflight.PreflightFile(absolute, "--export file", pathpreflight.Options{}); err != nil {
		return "", refuse("export_path", "%v", err)
	}
	return absolute, nil
}

// exportWriteRefusal classifies a failed exclusive write of raw to path. An
// occupied destination is refused and left as it was. The writer links the
// complete file into place before it finishes, so a failure that leaves
// exactly raw at path is a written export whose completion is unconfirmed:
// it is reported with exit 1, and the file is kept. Any other failure wrote
// nothing.
func exportWriteRefusal(path string, raw []byte, err error) error {
	if errors.Is(err, fs.ErrExist) {
		return refuse("export_exists", "%s already exists; the export never replaces a file: %v", path, err)
	}
	if written, readErr := os.ReadFile(path); readErr == nil && bytes.Equal(written, raw) {
		return &refusal{code: "export_unconfirmed", message: fmt.Sprintf("the export was written to %s, but its write did not complete: %v; check the file before using it", path, err), exit: 1}
	}
	return fmt.Errorf("write the export to %s: %w", path, err)
}
