package main

import (
	"context"
	"encoding/json"
	"github.com/awebai/aw/aweb/awconfig"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A start with nobody signed in on the machine (aweb-aein.27). The
// framework's start asks this client who the person is. For a start an
// owner's act asked for, the machine hands the act to the framework in a
// file, `aweb spawn --owner-act FILE`, and the framework gives the file back
// to the client where it would otherwise have read the person signed in.
// The client believes nothing in it: it makes every check on the act again,
// and answers only for the act this machine is running now, from the one
// place the machine writes such files. So a file a person writes gains them
// nothing: an act the machine was never given is not in its seen store, one
// it has answered is refused, and the owner's signature, this machine, the
// window and the membership are all proved again.

// codeOwnerActNotHanded refuses a file that is not one this machine handed
// to a start, and codeOwnerActNotRunning an act it is not running now.
const (
	codeOwnerActNotHanded  = "owner_act_not_handed"
	codeOwnerActNotRunning = "owner_act_not_running"
)

// handedMachineAct is the file: the act and what the service carried with
// it that a start reads. Nothing in it is secret: the act and the
// certificate are signed and public to the team, and the invitation a
// service gives for a team whose key it holds stays with the machine, which
// says here only that there is one.
type handedMachineAct struct {
	Act        string `json:"act"`
	Signature  string `json:"signature"`
	Membership string `json:"membership"`
	Hosted     bool   `json:"hosted,omitempty"`
}

// handedDir is where the machine writes the acts it hands to starts, beside
// the acts it has seen.
func (m *machineActs) handedDir() string { return m.seen + "-handed" }

func (m *machineActs) handedPath(requestID string) string {
	return filepath.Join(m.handedDir(), requestID+".json")
}

// hand writes act, as given, where its start reads it, and returns the
// file. The start removes it when its run returns.
func (m *machineActs) hand(act *awid.MachineAct, given signedMachineAct) (string, error) {
	if err := os.MkdirAll(m.handedDir(), 0o700); err != nil {
		return "", err
	}
	data, err := json.Marshal(handedMachineAct{Act: given.Act, Signature: given.Signature, Membership: given.Membership, Hosted: given.Invitation != ""})
	if err != nil {
		return "", err
	}
	path := m.handedPath(act.RequestID)
	return path, atomicfile.Write(path, data, 0o600)
}

// handed reads the act in path and proves it again: path is the machine's
// own file for the act; the act is its owner's instruction to this machine,
// now; and the machine has seen it and not answered it, which is to say it
// is running it.
func (m *machineActs) handed(ctx context.Context, path string) (*awid.MachineAct, handedMachineAct, error) {
	var file handedMachineAct
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &file) != nil {
		return nil, file, refuse(codeOwnerActNotHanded, "%s is not an act this machine handed to a start", path)
	}
	act, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + file.Act))
	if err != nil {
		return nil, file, refuse(awid.MachineActMalformed, "%s holds no act: %v", path, err)
	}
	own, ownErr := os.Stat(m.handedPath(act.RequestID))
	given, givenErr := os.Stat(path)
	if act.Act != "agent.start" || ownErr != nil || givenErr != nil || !os.SameFile(own, given) {
		return nil, file, refuse(codeOwnerActNotHanded, "%s is not an act this machine handed to a start", path)
	}
	self, err := loadStandingIdentity(m.home, m.resolver)
	if err != nil {
		return nil, file, err
	}
	code, err := m.proved(ctx, self, act, file.Signature)
	if err != nil {
		return nil, file, err
	}
	if code != "" {
		return nil, file, refuse(code, "the act in %s is not one this machine runs for its owner (%s)", path, code)
	}
	record, err := m.read(act.RequestID + ".json")
	if err != nil || record.ActSHA256 != act.SHA256 || record.Answer != nil {
		return nil, file, refuse(codeOwnerActNotRunning, "this machine is not running the act in %s now", path)
	}
	return act, file, nil
}

// exportHandedMembership is `aweb id team fetch-cert --export` for a start
// an owner's act asked for: in place of the person signed in, the owner of
// the act in path, proved again, and their membership of team in domain,
// proved again from the certificate the service gave, written to out as the
// membership artifact a seat's start pins.
func (m *machineActs) exportHandedMembership(ctx context.Context, path, domain, team, out string) (teamExportCertOutput, error) {
	teamID := awid.BuildTeamID(awconfig.NormalizeDomain(domain), strings.ToLower(strings.TrimSpace(team)))
	out, err := checkExportPath(out)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	act, file, err := m.handed(ctx, path)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	if act.String("team_id") != teamID {
		return teamExportCertOutput{}, refuse(awid.MachineActTeamNotAllowed, "the act in %s starts an agent in %s, not in %s", path, act.String("team_id"), teamID)
	}
	artifact, check := m.ownerMembership(ctx, act, file.Membership)
	if check != "" {
		return teamExportCertOutput{}, refuse(check, "%s is not proved a member of %s (%s)", act.Owner, teamID, check)
	}
	handback, err := parseMembershipHandback(artifact)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	self, err := loadStandingIdentity(m.home, m.resolver)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return teamExportCertOutput{}, err
	}
	if err := atomicfile.WriteExclusive(out, artifact, 0o644); err != nil {
		return teamExportCertOutput{}, exportWriteRefusal(out, artifact, err)
	}
	return teamExportCertOutput{
		Status: "exported", TeamID: teamID, CertificateID: handback.CertificateID, CertificateSHA256: handback.CertificateSHA256, ExportPath: out,
		// A team whose key a service holds is one it gave an invitation for.
		Person: &exportedPerson{ID: act.Owner, Domain: chain.Leaf().Domain(), RegistryURL: self.record.RegistryURL, HostedTeam: file.Hosted},
	}, nil
}

// machineActsOfThisMachine is this machine's own acts, as its wake service
// holds them: its home, and the acts it has seen.
func machineActsOfThisMachine(resolver awid.TXTResolver) (*machineActs, error) {
	root, err := machineStatementHome()
	if err != nil {
		return nil, err
	}
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return nil, err
	}
	store, err := wakeStore("", false)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, refuse(codeOwnerActNotRunning, "this machine's wake service is not installed, so it runs no act")
	}
	return &machineActs{home: home, seen: filepath.Join(store.Dir(), "machine-acts"), resolver: resolver, now: time.Now,
		logf: func(string, ...any) {}}, nil
}
