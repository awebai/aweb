package main

import (
	"context"
	"encoding/json"
	"errors"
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
// codeOwnerActNoInvitation refuses an act that came with no invitation for
// the service and the invitation asked about.
const (
	codeOwnerActNotHanded    = "owner_act_not_handed"
	codeOwnerActNotRunning   = "owner_act_not_running"
	codeOwnerActNoInvitation = "owner_act_no_invitation"
)

// handedMachineAct is the file: the act and what the service carried with
// it. The act and the certificate are signed and public to the team. The
// invitation, which a service gives for a team whose key it holds, is the
// one secret: it admits a seat, though only one this machine states, with
// its key, that it made on this act.
type handedMachineAct struct {
	Act        string `json:"act"`
	Signature  string `json:"signature"`
	Membership string `json:"membership"`
	Invitation string `json:"invitation,omitempty"`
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
	data, err := json.Marshal(handedMachineAct{Act: given.Act, Signature: given.Signature, Membership: given.Membership, Invitation: given.Invitation})
	if err != nil {
		return "", err
	}
	path := m.handedPath(act.RequestID)
	return path, atomicfile.Write(path, data, 0o600)
}

// seatRefusalPath is where the accept of the seat a start makes leaves, for
// the machine that handed it the act in handed, the code of why the team's
// service did not admit the seat: one code and a newline, beside the act, in
// the machine's own directory, and removed with the act.
func seatRefusalPath(handed string) string { return strings.TrimSuffix(handed, ".json") + ".refused" }

// leftSeatRefusal reports whether the start handed the act in handed left
// anything there.
func leftSeatRefusal(handed string) bool {
	_, err := os.Lstat(seatRefusalPath(handed))
	return err == nil
}

// seatLeft is the code the start left, when what it left is exactly one
// code and a newline: read as the machine's own private file, never through
// a link and never from anything but a regular file, so nothing left there
// can hold the act's answer up.
func seatLeft(handed string) (string, bool) {
	data, err := readSeatBindingPrivateFileBytes(seatRefusalPath(handed), 128)
	code, ended := strings.CutSuffix(string(data), "\n")
	if err != nil || !ended || !hostedAcceptRefusalCode.MatchString(code) {
		return "", false
	}
	return code, true
}

// leaveSeatRefusal is the accept of a seat whose start this machine handed
// the act in ownerAct, which ended with out and err and left the seat's
// record saying settled. A seat its record says was not admitted leaves the
// code of why, when the service or the record gave one. A seat whose record
// cannot say, as one whose request was sent and whose last answer is a wait
// or a refusal of a later send, leaves machineActSeatUnsettled: its home is
// kept. Any other end leaves nothing, and removes what an earlier run of the
// accept left.
func leaveSeatRefusal(ownerAct, settled string, out any, err error, resolver awid.TXTResolver) {
	if acts, actsErr := machineActsOfThisMachine(resolver); actsErr == nil {
		acts.leaveSeatRefusal(ownerAct, settled, out, err)
	}
}

func (m *machineActs) leaveSeatRefusal(ownerAct, settled string, out any, err error) {
	code := ""
	var refused *refusal
	_, waiting := out.(hostedAcceptPending)
	switch {
	case settled == hostedOutcomeNotAdmitted && errors.As(err, &refused):
		code = refused.notAdmitted
	case settled == hostedOutcomeUnknown && (waiting || err != nil):
		code = machineActSeatUnsettled
	}
	m.leaveCode(ownerAct, code)
}

// leaveCode leaves code beside the act in ownerAct, when that is the
// machine's own file of an act it handed to a start, and removes what an
// earlier step of the start left there when code is not a code.
func (m *machineActs) leaveCode(ownerAct, code string) {
	own := m.handedPath(strings.TrimSuffix(filepath.Base(ownerAct), ".json"))
	ownInfo, ownErr := os.Stat(own)
	given, givenErr := os.Stat(ownerAct)
	if ownErr != nil || givenErr != nil || !os.SameFile(ownInfo, given) {
		return
	}
	if !hostedAcceptRefusalCode.MatchString(code) {
		_ = os.Remove(seatRefusalPath(own))
		return
	}
	_ = atomicfile.Write(seatRefusalPath(own), []byte(code+"\n"), 0o600)
}

// seatStartRequest is the request id of the owner's act whose start made
// the seat of b: the one in the machine's statement the seat's accept sent
// and kept, in the seat's own record of that accept. It is empty for a seat
// no act's start made, or whose record does not say.
func seatStartRequest(b seatBinding, seat seatBindingSeat) string {
	kept, err := readHostedAcceptRecord(b.SeatHome, b.BindingID)
	if err != nil || kept == nil || kept.meta.MemberDIDKey != seat.DIDKey {
		return ""
	}
	var request struct {
		Statement string `json:"machine_statement"`
	}
	var stated struct {
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(kept.private().Request, &request) != nil || json.Unmarshal([]byte(request.Statement), &stated) != nil {
		return ""
	}
	return stated.RequestID
}

// leaveConnectRefusal is the connect of a seat, which ended with err, given
// the act in ownerAct; start is the request id of the act whose start made
// that seat (seatStartRequest). The team's server refusing the connect
// because it holds the seat's name for another agent, 409 alias_active,
// leaves machineActNameHeld beside the act, when the act is that start's
// and the file the machine's own of it. A connect given any other act
// leaves nothing and touches nothing, and so does any other end.
func leaveConnectRefusal(ownerAct, start string, err error, resolver awid.TXTResolver) {
	if acts, actsErr := machineActsOfThisMachine(resolver); actsErr == nil {
		acts.leaveConnectRefusal(ownerAct, start, err)
	}
}

func (m *machineActs) leaveConnectRefusal(ownerAct, start string, err error) {
	if held := (connectNameHeld{}); errors.As(err, &held) && start != "" && filepath.Base(ownerAct) == start+".json" {
		m.leaveCode(ownerAct, machineActNameHeld)
	}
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
		Person: &exportedPerson{ID: act.Owner, Domain: chain.Leaf().Domain(), RegistryURL: self.record.RegistryURL, HostedTeam: file.Invitation != ""},
	}, nil
}

// handedInvitation is `aweb team invite-agent` for a start an owner's act
// asked for, in a team whose key a service holds. A person signed in mints
// their seat's invitation; here the service gave one with the act, and the
// machine, having proved the act again, writes it to out for the seat to
// accept. Nothing is minted and the service is not asked.
func (m *machineActs) handedInvitation(ctx context.Context, path, teamID, service, out string) (agentInviteOutput, error) {
	var none agentInviteOutput
	base, err := checkServiceBase(service)
	if err != nil {
		return none, err
	}
	if out = strings.TrimSpace(out); out == "" {
		return none, usage("--out is required: the new file the invitation is written to")
	}
	act, file, err := m.handed(ctx, path)
	if err != nil {
		return none, err
	}
	if act.String("team_id") != strings.TrimSpace(teamID) {
		return none, refuse(awid.MachineActTeamNotAllowed, "the act in %s starts an agent in %s, not in %s", path, act.String("team_id"), teamID)
	}
	token, err := awid.ParseHostedInvitationToken(file.Invitation)
	if err != nil || token.Encoded() != file.Invitation || !token.MatchesService(base) {
		return none, refuse(codeOwnerActNoInvitation, "the act in %s came with no invitation to %s at %s", path, teamID, base)
	}
	written, err := prepareInvitationFile(out)
	if err != nil {
		return none, err
	}
	defer written.discard()
	if err := written.commit(token.Encoded()); err != nil {
		return none, err
	}
	return agentInviteOutput{Status: "invited", TeamID: act.String("team_id"), AliasHint: act.String("name"), InvitationFile: out}, nil
}

// seatStatement is this machine's signed word that the invitation token,
// which came with the act in path, is for the seat of key seatDIDKey and
// name alias: the seat it made on that act. The act is proved again, and is
// one the machine is running now.
func (m *machineActs) seatStatement(ctx context.Context, path, token, seatDIDKey, alias string, now func() time.Time) (string, string, error) {
	act, file, err := m.handed(ctx, path)
	if err != nil {
		return "", "", err
	}
	if file.Invitation == "" || file.Invitation != token {
		return "", "", refuse(codeOwnerActNoInvitation, "the invitation is not the one the act in %s came with", path)
	}
	if act.String("name") != alias {
		return "", "", refuse(awid.MachineActNameTaken, "the act in %s starts %s, not %s", path, act.String("name"), alias)
	}
	self, err := loadStandingIdentity(m.home, m.resolver)
	if err != nil {
		return "", "", err
	}
	return awid.SignMachineActSeat(self.key, awid.MachineActSeatStatement{
		Machine: self.id, RequestID: act.RequestID, Token: token, SubjectDIDKey: seatDIDKey, MadeAt: now().UTC().Format("2006-01-02T15:04:05Z"),
	})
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
