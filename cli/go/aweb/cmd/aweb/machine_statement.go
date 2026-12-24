package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A local seat whose nearest registered identity is its machine, at another
// registry than its team, carries its machine's ID statement
// (docs/team-auth-envelope-v2.md, "Ordinary member standing"; docs/aweb-sot.md,
// "Local membership evidence for standing"; aweb-adyx.43.3). Only the
// machine's key can read that statement (GET /v1/did/{did_aw}/full is the
// holder's own read), and a seat never holds it. So the machine reads its own
// statement and keeps it in its home (standinghome.MachineStatementFile), and
// the seat reads the kept one without writing and verifies it again.

// The wake service reads the machine's statement again once the kept one has
// less than machineStatementRefresh left. A statement lives 30 minutes
// (docs/awid-sot.md, "Acquiring the statement"), so that is every 10. It
// looks every machineStatementTick, comparing wall-clock times, so a computer
// that slept past the refresh renews within a tick of waking (aweb-adyx.43.3.1);
// a read that fails is tried again at the next tick. With no machine added
// it looks again after machineStatementIdle.
var machineStatementRefresh, machineStatementTick, machineStatementIdle = 20 * time.Minute, time.Minute, 10 * time.Minute

// keepMachineStatementNow is the keep the wake service runs.
var keepMachineStatementNow = keepMachineStatement

// keepMachineStatement reads the ID statement of the machine in root from its
// registry, signed with the machine's own key, verifies it for the machine's
// own registered certificate, key and registry, and keeps it. It reads only
// the home's own statement: a home whose nearest registered identity is
// another, such as a seat's, refuses before any request. It returns when the
// kept statement expires.
func keepMachineStatement(ctx context.Context, root string, resolver awid.TXTResolver) (time.Time, error) {
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return time.Time{}, err
	}
	if home.State != standinghome.StateStanding {
		return time.Time{}, fmt.Errorf("%s is not a standing home", root)
	}
	self, err := loadStandingIdentity(home, resolver)
	if err != nil {
		return time.Time{}, err
	}
	registered, ok, err := standinghome.RegisteredCertificate(self.record, self.chain)
	if err != nil {
		return time.Time{}, err
	}
	if !ok {
		return time.Time{}, fmt.Errorf("%s holds no registered certificate whose statement it could keep", root)
	}
	// The registry issues a statement while the identity itself is not
	// revoked, without reading its chain: a machine whose person is revoked
	// would still be issued one. So the machine keeps one only while its own
	// chain verifies now, up to a person.
	who, err := executeWho(ctx, home, "", resolver)
	if err != nil {
		return time.Time{}, err
	}
	if who.Outcome != string(awid.IDChainOutcomeNearestHuman) || who.HumanID == nil || who.IdentityValid == nil || !*who.IdentityValid {
		// A chain that does not verify now drops the kept statement, so the
		// seats are refused at once; one that could not be checked keeps it
		// until it lapses.
		if who.Outcome != string(awid.IDChainOutcomeUnavailable) {
			if err := standinghome.DropMachineStatement(home); err != nil {
				return time.Time{}, err
			}
		}
		return time.Time{}, fmt.Errorf("%s's chain does not verify now (%s): no statement is kept", root, who.Reason)
	}
	source := newIDStatementSource(self.record, self.chain, self.key, self.record.RegistryURL, nil, resolver)
	statement, _, err := source.acquire(ctx, registered)
	if err != nil {
		return time.Time{}, err
	}
	digest, err := awid.IDCertificateSHA256(registered.Signed())
	if err != nil {
		return time.Time{}, err
	}
	expiry, err := awid.VerifyMemberStanding(statement, self.record.RegistryURL, source.cachedKey, digest, self.record.DID, time.Now())
	if err != nil {
		return time.Time{}, err
	}
	kept := standinghome.MachineStatement{ID: registered.ID(), DIDKey: self.record.DID, Registry: self.record.RegistryURL, CertificateSHA256: digest, Statement: statement}
	if err := standinghome.KeepMachineStatement(home, kept); err != nil {
		return time.Time{}, err
	}
	return expiry, nil
}

// runMachineStatementKeeper keeps this user's machine's statement fresh while
// ctx lives, from the wake service, which aweb machine add starts. A machine
// not added, or not finished, has none to keep.
func runMachineStatementKeeper(ctx context.Context, resolver awid.TXTResolver, logf func(string, ...any)) {
	var renewAt time.Time
	for {
		// Round(0) drops the monotonic reading, which may not advance while
		// the computer sleeps: the comparison is on the wall clock.
		if now := time.Now().Round(0); !now.Before(renewAt) {
			renewAt = now.Add(machineStatementIdle)
			if root, err := machineStatementHome(); err != nil {
				logf("machine ID statement: %v", err)
			} else if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err == nil {
				if expiry, err := keepMachineStatementNow(ctx, root, resolver); err != nil {
					logf("machine ID statement not kept: %v", err)
					renewAt = now
				} else {
					logf("machine ID statement kept until %s", expiry.UTC().Format(time.RFC3339))
					renewAt = expiry.Round(0).Add(-machineStatementRefresh)
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				logf("machine ID statement: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(machineStatementTick):
		}
	}
}

// machineStatementWait bounds how long a connect waits for the statement its
// machine keeps, polling every machineStatementPoll: a seat started just after
// its machine was added connects once the wake service has kept one
// (aweb-adyx.43.3.1). A seat's start gives its whole connect step 75 seconds
// (framework seat-start.mjs EFFECT_TIMEOUT_MS), and connect itself may wait
// for the service after this, so the wait leaves it room to connect without
// and say why. After a key holder's admission the step has 30 seconds
// (FINISH_TIMEOUT_MS): a step told its limit ends the wait by its own
// deadline and refuses, as machine_statement_missing (aweb-aejk).
var machineStatementWait, machineStatementPoll = 40 * time.Second, time.Second

// stepDeadlineKey marks the context of a seat binding's step that was told
// its limit with the time its waits end by: the limit less stepReserve
// (main.go).
type stepDeadlineKey struct{}

// machineStatementMissing is a seat binding step's refusal when its machine
// keeps no ID statement by the step's deadline: what keeps one, and the
// commands to check and install it, in place of an end by the step's limit.
func machineStatementMissing() error {
	return withErrorCode("machine_statement_missing", errors.New("This machine keeps no ID statement yet, and the agent's start cannot wait longer for one. Its wake service keeps it: check that the wake service is running (aweb wake service status), and if it is not installed, install it (aweb wake service install)."))
}

// machineStatementUnverified is the refusal when the machine keeps a
// statement that was not verified by the step's deadline. It says no more
// than that: the check may have waited on its reads, or found the
// statement unusable. The wake service renews it.
func machineStatementUnverified() error {
	return withErrorCode("machine_statement_unverified", errors.New("This machine keeps an ID statement, but it could not be verified before the agent's start had to stop. Its wake service renews it: check that the wake service is running (aweb wake service status), then start the agent again."))
}

// machineStatementLate is the refusal of a wait cut at its step's deadline:
// unverified when the machine keeps a statement, missing when it keeps none.
func machineStatementLate() error {
	if root, err := machineStatementHome(); err == nil {
		if kept, err := standinghome.ReadMachineStatement(root); err == nil && kept != nil {
			return machineStatementUnverified()
		}
	}
	return machineStatementMissing()
}

// awaitMachineStatement is for a connect whose seat's nearest registered
// identity is this computer's machine, at another registry than teamRegistry,
// and whose machine keeps no usable statement yet. Connect records the handle
// of the ID statement it carries, and a service that checks member standing
// refuses every later request of a connection that recorded none. So it waits
// for the wake service to keep one, saying so on show, and reports whether
// one is kept now. With none, the seat connects without, as before, since a
// service that does not check member standing admits it, and show says what
// to do. Any other seat returns false at once.
//
// A seat binding's step told its limit waits only until its own deadline
// (stepDeadlineKey) when that comes first, and then refuses with
// machineStatementMissing: its starter would otherwise end it midway.
func (s *idStatementSource) awaitMachineStatement(ctx context.Context, teamRegistry string, show io.Writer) (bool, error) {
	if s.identity == nil || strings.TrimSpace(s.registry) == "" || awid.SameRegistryOrigin(s.registry, teamRegistry) {
		return false, nil
	}
	if _, _, err := s.registeredCertificate(); !errors.Is(err, standinghome.ErrRegisteredByAnother) || !s.underThisMachine() {
		return false, nil
	}
	deadline := time.Now().Add(machineStatementWait)
	step, stepped := ctx.Value(stepDeadlineKey{}).(time.Time)
	cut := stepped && step.Before(deadline)
	// Cut, the deadline bounds the poll's timer and every read of its
	// check, and is checked before a poll starts and before its answer is
	// acted on: nothing of the wait outlasts the step.
	check := ctx
	if cut {
		deadline = step
		var cancel context.CancelFunc
		check, cancel = context.WithDeadline(ctx, step)
		defer cancel()
	}
	fmt.Fprintln(show, "Waiting for this machine's ID statement, which its wake service keeps.")
	for {
		if cut && !time.Now().Before(deadline) {
			return false, machineStatementLate()
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-check.Done():
			return false, machineStatementLate()
		case <-time.After(machineStatementPoll):
		}
		s.mu.Lock()
		_, kept, _ := s.machineStatement(check)
		s.mu.Unlock()
		// One reading of the clock decides what this poll's answer allows:
		// cut, an expired wait always refuses, and only the ordinary wait
		// connects without a statement.
		expired := !time.Now().Before(deadline)
		if expired && cut {
			return false, machineStatementLate()
		}
		if kept {
			return true, nil
		}
		if expired {
			fmt.Fprintln(show, "This machine keeps no ID statement, so the agent connects without one: where the team's service checks member standing, it refuses the agent's requests until the machine keeps one, and the agent then connects again by itself. Check that the wake service is running (aweb wake service status).")
			return false, nil
		}
	}
}

// underThisMachine reports whether the seat's nearest registered identity is
// the machine this computer added, the one whose statement its wake service
// keeps.
func (s *idStatementSource) underThisMachine() bool {
	chain, err := awid.IDChainFromBundle(s.chain)
	if err != nil {
		return false
	}
	nearest, ok := chain.NearestRegistered()
	if !ok {
		return false
	}
	root, err := machineStatementHome()
	if err != nil {
		return false
	}
	machine, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, standinghome.IdentityFile))
	return err == nil && machine.StableID == nearest.ID()
}
