package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// Export takes an explicit resident's already installed membership from that
// subject's authenticated registry read. It writes only the protected handback.
func executeAgentTeamExportCert(ctx context.Context, home standinghome.Home, domain, team, certificateID, subjectID, path string, resolver awid.TXTResolver) (teamExportCertOutput, error) {
	req, err := checkMembershipRequest(domain, team, certificateID, "")
	if err != nil {
		return teamExportCertOutput{}, err
	}
	if err := localcustody.Check(home.Root, true); err != nil {
		return teamExportCertOutput{}, refuse("export_home", "the agent export needs the resident's owner-only standing home: %v", err)
	}
	path, err = checkAgentHandbackPath(path)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	signed, err := standinghome.LoadSignedService(home, req.teamID)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	if signed.Identity.StableID != subjectID || signed.Certificate.CertificateID != req.certificateID {
		return teamExportCertOutput{}, refuse("member_mismatch", "the selected home does not hold the exact agent and certificate for this team")
	}
	agent, err := verifyPermanentAgent(ctx, home, subjectID, signed.Base, resolver)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	registry, pin, err := admissionRegistry(ctx, home, req.teamID, resolver)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	if pin != signed.Registry {
		return teamExportCertOutput{}, refuse("member_mismatch", "the selected agent's team registry changed during export")
	}
	cert, header, err := registry.FetchTeamCertificateHeaderWithSigner(ctx, pin, req.domain, req.team,
		req.certificateID, agent.self.record.DID, func(payload []byte, _ string) (string, []byte, error) {
			return awid.KeySigner(agent.self.key)(payload)
		})
	if err != nil {
		return teamExportCertOutput{}, currentCertificateRefusal(err)
	}
	same, err := sameTeamCertificate(cert, signed.Certificate)
	if err != nil || !same || (cert.MemberAddress != "" && cert.MemberAddress != agent.self.record.Address) {
		return teamExportCertOutput{}, refuse("member_mismatch", "the registry's exact current certificate differs from this agent's installed membership")
	}
	sum := sha256.Sum256([]byte(header))
	handback := awid.MembershipHandback{RegistryURL: pin, TeamID: req.teamID, CertificateID: req.certificateID,
		CertificateSHA256: hex.EncodeToString(sum[:]), Certificate: header}
	if _, err := handback.CheckAgent(awid.ExpectedAgentMembership{
		RegistryURL: pin, TeamID: req.teamID, CertificateID: req.certificateID, AgentDIDAW: subjectID, AgentDIDKey: agent.self.record.DID,
	}); err != nil {
		return teamExportCertOutput{}, err
	}
	raw, err := exportArtifact(handback)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	err = withHomeLock(home, func() error {
		if err := agent.self.unchanged(); err != nil {
			return err
		}
		if err := signed.RecheckCredentials(home); err != nil {
			return err
		}
		if _, err := checkAgentHandbackPath(path); err != nil {
			return err
		}
		if err := atomicfile.WriteExclusive(path, raw, 0o600); err != nil {
			return exportWriteRefusal(path, raw, err)
		}
		return nil
	})
	if err != nil {
		return teamExportCertOutput{}, err
	}
	return teamExportCertOutput{Status: "exported", TeamID: req.teamID, CertificateID: req.certificateID,
		CertificateSHA256: handback.CertificateSHA256, ExportPath: path}, nil
}

func checkAgentHandbackPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || path == "-" {
		return "", usage("--export needs a private file; the handback is never written to stdout")
	}
	checked, err := checkExportPath(path)
	if err != nil {
		return "", err
	}
	if err := localcustody.Check(filepath.Dir(checked), true); err != nil {
		return "", refuse("export_path", "the agent export needs an owner-only output directory: %v", err)
	}
	return checked, nil
}
