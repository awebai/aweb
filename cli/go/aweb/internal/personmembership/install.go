// Package personmembership owns a self-held person's team memberships on this
// machine: the canonical person record directory's teams.yaml and team-certs
// (awconfig.HumanRecordDir), under the person's record lock. Every writer of a
// person's membership installs through Install, whatever custody signs for
// the person and however the certificate was obtained; there is no second
// membership store.
//
// Install is the local commit only. The caller acquires and verifies the
// certificate's current registry evidence before calling it, outside the
// lock, and Install makes no request.
package personmembership

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// Status is what Install did.
type Status string

const (
	Installed        Status = "installed"
	AlreadyInstalled Status = "already_installed"
)

// Refusal is an install Install refused, with a stable code.
type Refusal struct{ Code, Message string }

func (r *Refusal) Error() string { return r.Message }

// Request is one certificate to install as the membership of one person.
type Request struct {
	// RecordDir is the person's canonical record directory.
	RecordDir string
	// PersonID and PersonDIDKey are the person the caller selected: the
	// certificate must name exactly them, globally, in TeamID.
	PersonID, PersonDIDKey string
	TeamID                 string
	// RegistryURL is the team's registry the certificate was verified at,
	// recorded as the membership's registry.
	RegistryURL string
	Certificate *awid.TeamCertificate
	// Force replaces another certificate held for the team; without it that
	// is refused certificate_conflict.
	Force bool
	// Active makes a newly installed team the one the person acts in when
	// they name none, whatever it was before.
	Active bool
	// Unchanged is called under the lock before anything is read or written,
	// and refuses when the selected person changed since the caller selected
	// them.
	Unchanged func() error
}

// Lock runs write holding the person's record lock, the lock every writer of
// the person's records on this machine holds (aw's issuer lock beside the
// person's invitations, cmd/aw/id_child.go:696-708).
func Lock(dir string, write func() error) error {
	lock, err := awconfig.LockExclusive(awconfig.IdentityInvitationsDir(dir) + ".lock")
	if err != nil {
		return fmt.Errorf("lock the person's records: %w", err)
	}
	defer lock.Close()
	return write()
}

// CheckCertificate requires cert to name the person at their key, globally,
// in teamID.
func CheckCertificate(cert *awid.TeamCertificate, teamID, personID, personDIDKey string) error {
	if cert == nil || cert.Team != teamID || cert.MemberDIDAW != personID || cert.MemberDIDKey != personDIDKey ||
		awid.NormalizeIdentityScope(cert.IdentityScope) != awid.IdentityModeGlobal {
		var named string
		if cert != nil {
			named = fmt.Sprintf("certificate %s of %s names member %s %s (%s)", cert.CertificateID, cert.Team, cert.MemberDIDAW, cert.MemberDIDKey, cert.IdentityScope)
		} else {
			named = "no certificate"
		}
		return &Refusal{Code: "member_mismatch", Message: fmt.Sprintf("%s, not human %s %s (%s) in %s", named, personID, personDIDKey, awid.IdentityModeGlobal, teamID)}
	}
	return nil
}

// SameCertificate reports whether a and b are the same certificate, byte for
// byte as a certificate file holds it.
func SameCertificate(a, b *awid.TeamCertificate) (bool, error) {
	encodedA, err := awid.EncodeTeamCertificateFile(a)
	if err != nil {
		return false, err
	}
	encodedB, err := awid.EncodeTeamCertificateFile(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(encodedA, encodedB), nil
}

// Install records r.Certificate as the person's membership of r.TeamID,
// under the person's lock: the person must be unchanged and the certificate
// must name them. The same certificate already installed from the same
// registry is AlreadyInstalled and writes nothing. Another certificate for the
// team is certificate_conflict unless r.Force, which replaces only that
// certificate. The certificate file is written, then teams.yaml, each
// replaced atomically. It returns the membership's certificate path.
func Install(r Request) (Status, string, error) {
	if r.Unchanged == nil || strings.TrimSpace(r.RecordDir) == "" || strings.TrimSpace(r.RegistryURL) == "" {
		return "", "", fmt.Errorf("a person's membership install needs the record, the team's registry and the selected person")
	}
	status, certPath := Installed, ""
	err := Lock(r.RecordDir, func() error {
		if err := r.Unchanged(); err != nil {
			return err
		}
		if err := CheckCertificate(r.Certificate, r.TeamID, r.PersonID, r.PersonDIDKey); err != nil {
			return err
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(r.RecordDir)
		if errors.Is(err, os.ErrNotExist) {
			state, err = &awconfig.TeamState{}, nil
		}
		if err != nil {
			return err
		}
		membership := state.Membership(r.TeamID)
		if membership != nil {
			same := false
			if installed, err := Certificate(r.RecordDir, membership); err == nil && strings.TrimSpace(membership.RegistryURL) == r.RegistryURL {
				if same, err = SameCertificate(installed, r.Certificate); err != nil {
					return err
				}
			}
			if same {
				status, certPath = AlreadyInstalled, membership.CertPath
				return nil
			}
			if !r.Force {
				return &Refusal{Code: "certificate_conflict", Message: fmt.Sprintf("human %s already holds a different certificate for %s; --force replaces it", r.PersonID, r.TeamID)}
			}
		}
		rel, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(r.RecordDir, r.TeamID, r.Certificate)
		if err != nil {
			return err
		}
		if membership == nil {
			state.Memberships = append(state.Memberships, awconfig.TeamMembership{TeamID: r.TeamID})
			membership = &state.Memberships[len(state.Memberships)-1]
		}
		membership.Alias = strings.TrimSpace(r.Certificate.Alias)
		membership.CertPath = filepath.ToSlash(rel)
		membership.JoinedAt = r.Certificate.IssuedAt
		membership.RegistryURL = r.RegistryURL
		if state.ActiveTeam == "" || r.Active {
			state.ActiveTeam = r.TeamID
		}
		certPath = membership.CertPath
		return awconfig.SaveTeamStateToIdentityHome(r.RecordDir, state)
	})
	if err != nil {
		return "", "", err
	}
	return status, certPath, nil
}

// KeepStanding records evidence, the registry's statement that certificate is
// in good standing, with the person's membership of teamID, so that the
// person's next command within the statement's life presents it without
// asking the registry again (as a home keeps its own:
// standinghome.StoreMemberStanding). It writes only when the membership
// still records this exact certificate from this registry, and only a
// statement that verifies for it now. It makes no request.
//
// It never waits for the person's lock: a command may ask for standing while
// it holds that lock itself. When the lock is taken it keeps nothing and
// says so (awconfig.ErrLockUnavailable); the statement is still the
// command's, and the next command fetches its own.
//
// The statement is no secret: it travels with every signed request, and the
// service checks it each time.
func KeepStanding(dir, teamID, registryURL string, certificate *awid.TeamCertificate, evidence *awid.CachedMemberStanding) error {
	if strings.TrimSpace(dir) == "" || certificate == nil || evidence == nil {
		return fmt.Errorf("a person's standing needs the record, the certificate and the statement")
	}
	fingerprint, err := awid.TeamCertificateFingerprint(certificate)
	if err != nil {
		return err
	}
	if _, err := awid.VerifyMemberStanding([]byte(evidence.Statement), registryURL, evidence.RegistryKey, fingerprint, certificate.MemberDIDKey, time.Now()); err != nil {
		return err
	}
	lock, err := awconfig.TryLockExclusive(awconfig.IdentityInvitationsDir(dir) + ".lock")
	if err != nil {
		return fmt.Errorf("lock the person's records: %w", err)
	}
	defer lock.Close()
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		return err
	}
	membership := state.Membership(teamID)
	if membership == nil || strings.TrimSpace(membership.RegistryURL) != strings.TrimSpace(registryURL) {
		return fmt.Errorf("the person's membership of %s changed while acquiring standing", teamID)
	}
	installed, err := Certificate(dir, membership)
	if err != nil {
		return err
	}
	if same, err := SameCertificate(installed, certificate); err != nil || !same {
		return fmt.Errorf("the person's certificate for %s changed while acquiring standing", teamID)
	}
	membership.Standing = evidence
	return awconfig.SaveTeamStateToIdentityHome(dir, state)
}

// Certificate is the certificate membership records in the person's record
// directory dir.
func Certificate(dir string, membership *awconfig.TeamMembership) (*awid.TeamCertificate, error) {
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
