package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// teamExportCertOutput is a person's exported membership.
type teamExportCertOutput struct {
	Status            string `json:"status"`
	TeamID            string `json:"team_id"`
	CertificateID     string `json:"certificate_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	ExportPath        string `json:"export_path"`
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
// certificateID of domain/team, written to path as the membership artifact,
// with nothing installed and no home written. It is runHumanFetchCert's read
// (cmd/aw/human_participation.go:338-404) without its install.
//
// The person is selected as the issuer commands select them: at a terminal
// (humanAtTerminal), then their record and installed chain read without the
// person's lock (loadHumanParent), verified current as a human's at the
// record's pin under the person's own domain's authority. The same pin must
// be the registry the team namespace's _awid record names. The member read is
// signed through the person's signing session as the record's key, and the
// record and chain are read again after the passphrase prompt, before the
// signature is used. The returned certificate must name the person, at that
// key, globally, in the team. The file is created exclusively, by write.
func executeTeamExportCert(ctx context.Context, p *personSelection, domain, team, certificateID, path string, resolver awid.TXTResolver, write func(string, []byte) error) (teamExportCertOutput, error) {
	team = strings.ToLower(strings.TrimSpace(team))
	domain = awconfig.NormalizeDomain(domain)
	certificateID = strings.TrimSpace(certificateID)
	if team == "" {
		return teamExportCertOutput{}, usage("--team is required")
	}
	if domain == "" {
		return teamExportCertOutput{}, usage("--namespace is required")
	}
	if certificateID == "" {
		return teamExportCertOutput{}, usage("--cert-id is required")
	}
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return teamExportCertOutput{}, usage("--export needs both --human and --human-domain: it reads as that person")
	}
	path, err := checkExportPath(path)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	teamID := awid.BuildTeamID(domain, team)
	if err := p.Terminal(); err != nil {
		return teamExportCertOutput{}, fmt.Errorf("--human signs as %s: %w", id, err)
	}
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	record := selected.record
	pin := strings.TrimSpace(record.RegistryURL)
	if pin == "" {
		return teamExportCertOutput{}, usage("human %s records no registry, so its membership cannot be read", record.StableID)
	}

	status, err := pinnedStatus(ctx, resolver, personDomain, pin)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	subject := awid.IDChainSubject{ID: record.StableID, DIDKey: record.DIDKey}
	verdict := awid.VerifyIDChain(selected.chain, subject, status.IDChainEvidence(ctx, selected.chain, subject, personDomain), personDomain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return teamExportCertOutput{}, fmt.Errorf("human %s is not current at %s: %s", record.StableID, pin, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "human" {
		return teamExportCertOutput{}, fmt.Errorf("human %s's chain is not a human's", record.StableID)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return teamExportCertOutput{}, err
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return teamExportCertOutput{}, err
	}

	show := p.Show
	if show == nil {
		show = os.Stderr
	}
	session := newHumanSigningSession(record, p.Keychain, p.Prompt, show)
	session.operation = "export membership certificate " + certificateID + " of " + teamID
	session.watchSignals()
	defer session.close()
	// The signature may wait on the passphrase prompt, so the person's
	// selection is read again after it, before the signature is used.
	sign := func(payload []byte, description string) (string, []byte, error) {
		key, signature, err := session.sign(payload, description)
		if err != nil {
			return "", nil, err
		}
		current, err := loadHumanParent(personDomain, record.StableID)
		if err != nil {
			return "", nil, fmt.Errorf("human %s changed after it was selected: %w", record.StableID, err)
		}
		if !reflect.DeepEqual(current.record, selected.record) || !reflect.DeepEqual(current.chain, selected.chain) {
			return "", nil, fmt.Errorf("human %s changed after it was selected; nothing was exported", record.StableID)
		}
		return key, signature, nil
	}
	cert, header, err := registry.FetchTeamCertificateHeaderWithSigner(ctx, pin, domain, team, certificateID, record.DIDKey, sign)
	if err != nil {
		return teamExportCertOutput{}, currentCertificateRefusal(fmt.Errorf("fetch certificate: %w", err))
	}
	if cert.Team != teamID || cert.CertificateID != certificateID || cert.MemberDIDAW != record.StableID ||
		cert.MemberDIDKey != record.DIDKey || awid.NormalizeIdentityScope(cert.IdentityScope) != awid.IdentityModeGlobal {
		return teamExportCertOutput{}, refuse("member_mismatch", "certificate %s of %s names member %s %s (%s), not human %s %s (%s)",
			cert.CertificateID, cert.Team, cert.MemberDIDAW, cert.MemberDIDKey, cert.IdentityScope, record.StableID, record.DIDKey, awid.IdentityModeGlobal)
	}

	sum := sha256.Sum256([]byte(header))
	handback := awid.MembershipHandback{RegistryURL: pin, TeamID: teamID, CertificateID: certificateID, CertificateSHA256: hex.EncodeToString(sum[:]), Certificate: header}
	raw, err := exportArtifact(handback)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	// The passphrase prompt and the registry read lie between the file's
	// first check and its write, so it is checked again.
	if _, err := checkExportPath(path); err != nil {
		return teamExportCertOutput{}, err
	}
	if err := write(path, raw); err != nil {
		return teamExportCertOutput{}, exportWriteRefusal(path, raw, err)
	}
	return teamExportCertOutput{Status: "exported", TeamID: teamID, CertificateID: certificateID, CertificateSHA256: handback.CertificateSHA256, ExportPath: path}, nil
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
