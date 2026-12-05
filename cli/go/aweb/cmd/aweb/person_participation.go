package main

// A self-held person on this machine connects to their team's service and
// mails as themselves: aw's human participation (cmd/aw/human_participation.go
// at 8a93651be7) for its certificate installation, connect and the four mail
// commands, approved by Juan for the native client on 5 December 2026
// (aweb-adyx.11.2.4). The person's key stays in their keychain, encrypted under
// their passphrase; each command unlocks it once at a terminal, describes
// every signature, and wipes it on any exit (humanSigningSession). The person
// is not a standing home: their membership is kept in their own record
// (awconfig.HumanRecordDir), and no standing home is selected or written.
// aw's app, manifest and team-auth participation is not carried, and the
// person has no encryption keys here, so they send plaintext only.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

const (
	personSelectorsRequired = "--human and --human-domain are both required"
	personHomeConflict      = "--human conflicts with --identity-home, AWEB_STANDING_IDENTITY_HOME or AWEB_IDENTITY_HOME; select one principal"
)

// personRequested reports whether cmd's --human or --human-domain was given,
// even empty.
func personRequested(cmd *cobra.Command) bool {
	return cmd.Flags().Changed("human") || cmd.Flags().Changed("human-domain")
}

// addPersonFlags gives cmd the person selectors.
func addPersonFlags(cmd *cobra.Command, human, humanDomain *string, use string) {
	cmd.Flags().StringVar(human, "human", "", use+" as this self-held person (did:aw) on this machine")
	cmd.Flags().StringVar(humanDomain, "human-domain", "", "The person's domain, with --human")
}

// selectPerson is the person --human and --human-domain name, at this
// terminal. Both selectors are required, and no home may be selected beside
// them: neither an explicit --identity-home nor an ambient home variable, the
// standing client's or aw's. It reads nothing.
func selectPerson(cmd *cobra.Command, human, humanDomain string) (*personSelection, error) {
	if strings.TrimSpace(human) == "" || strings.TrimSpace(humanDomain) == "" {
		return nil, usage(personSelectorsRequired)
	}
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		return nil, usage(personHomeConflict)
	}
	for _, name := range []string{standinghome.EnvVar, "AWEB_IDENTITY_HOME"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return nil, usage(personHomeConflict)
		}
	}
	return &personSelection{
		ID: human, Domain: humanDomain, Keychain: awconfig.HumanKeychain{},
		Prompt: awid.TerminalPassphrasePrompt(), Terminal: humanAtTerminal, Show: cmd.ErrOrStderr(),
	}, nil
}

// executePersonInstallCert is fetch-cert's person form: the person's member
// read of their own certificate (fetchPersonCertificate), installed into
// their record on this machine with the pin it was read at as the
// membership's registry, as aw's runHumanFetchCert installs it
// (cmd/aw/human_participation.go:338-405).
//
// The install is written under the person's lock, after their record and
// chain are read again unchanged: the certificate file, then teams.yaml, each
// replaced atomically. The certificate already installed for the team is
// already_installed and nothing is written. Another certificate for the team
// is certificate_conflict unless force is given; force replaces only that
// certificate, never the person, key or team, which the read already bound.
func executePersonInstallCert(ctx context.Context, p *personSelection, domain, team, certificateID string, force bool, resolver awid.TXTResolver) (teamFetchCertOutput, error) {
	request, err := checkMembershipRequest(domain, team, certificateID)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	if strings.TrimSpace(p.ID) == "" || awconfig.NormalizeDomain(p.Domain) == "" {
		return teamFetchCertOutput{}, usage(personSelectorsRequired)
	}
	fetched, err := fetchPersonCertificate(ctx, p, request, "install membership certificate "+request.certificateID+" of "+request.teamID, resolver)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	personDomain := awconfig.NormalizeDomain(p.Domain)
	dir := fetched.selected.dir
	cert := fetched.cert
	out := teamFetchCertOutput{Status: string(certificateInstalled), TeamID: request.teamID, Alias: strings.TrimSpace(cert.Alias), CertificateID: request.certificateID}
	err = humanRecordLock(dir)(func() error {
		if err := personUnchanged(personDomain, fetched.selected); err != nil {
			return err
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
		if errors.Is(err, os.ErrNotExist) {
			state, err = &awconfig.TeamState{}, nil
		}
		if err != nil {
			return err
		}
		membership := state.Membership(request.teamID)
		if membership != nil {
			installed, err := personMembershipCertificate(dir, membership)
			same := err == nil && installed.CertificateID == cert.CertificateID && strings.TrimSpace(membership.RegistryURL) == fetched.pin
			if same {
				out.Status, out.CertPath = string(certificateAlreadyInstalled), membership.CertPath
				return nil
			}
			if !force {
				return refuse("certificate_conflict", "human %s already holds another certificate for %s; --force replaces it", fetched.selected.record.StableID, request.teamID)
			}
		}
		rel, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, request.teamID, cert)
		if err != nil {
			return err
		}
		if membership == nil {
			state.Memberships = append(state.Memberships, awconfig.TeamMembership{TeamID: request.teamID})
			membership = &state.Memberships[len(state.Memberships)-1]
		}
		membership.Alias = strings.TrimSpace(cert.Alias)
		membership.CertPath = filepath.ToSlash(rel)
		membership.JoinedAt = cert.IssuedAt
		membership.RegistryURL = fetched.pin
		if state.ActiveTeam == "" {
			state.ActiveTeam = request.teamID
		}
		out.CertPath = membership.CertPath
		return awconfig.SaveTeamStateToIdentityHome(dir, state)
	})
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	return out, nil
}

// personMembershipCertificate is the certificate membership names, read from
// the person's record.
func personMembershipCertificate(dir string, membership *awconfig.TeamMembership) (*awid.TeamCertificate, error) {
	path, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: dir}, membership.CertPath)
	if err != nil {
		return nil, err
	}
	cert, err := awid.LoadTeamCertificate(path)
	if err != nil {
		return nil, fmt.Errorf("load team certificate for %s: %w", membership.TeamID, err)
	}
	return cert, nil
}
