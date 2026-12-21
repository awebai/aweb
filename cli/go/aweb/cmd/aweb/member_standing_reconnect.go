package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// ReconnectForStanding is the one reconnect of a running seat that its team's
// service refused standing_denied (awid.MemberStandingReconnector;
// aweb-adyx.43.3.1). A seat whose nearest registered ID is this computer's
// machine, at another registry than its team, connects without an ID
// statement when the machine keeps none yet (awaitMachineStatement), and the
// service then records no ID handle for it. Once the machine keeps a
// statement, the seat connects again, through the same connect as at its
// start, with the credential its requests are signed with, and reports
// whether it did. For any other seat, or with no statement kept, it does
// nothing and the refusal stands.
//
// It lives outside member_standing.go, which the custody companion compiles
// alone (scripts/e2e/installed/aegi17-custody/build.py): there the source
// has no reconnect, and a refusal stands.
// reconnectNotice is where the reconnect says what it did: the process's
// standard error, as for connect's own wait.
var reconnectNotice io.Writer = os.Stderr

func (s *teamStandingSource) ReconnectForStanding(ctx context.Context) bool {
	identity, ok := s.identity.(*idStatementSource)
	if !ok || s.sign != nil || identity == nil {
		return false
	}
	if !identity.machineStatementKept(ctx, s.signed.Registry) {
		return false
	}
	certificateID := s.signed.Certificate.CertificateID
	expect := func(selection connectSelection) error {
		if selection.cert == nil || selection.cert.CertificateID != certificateID {
			return fmt.Errorf("the home's certificate changed")
		}
		return nil
	}
	if _, err := executeWorkspaceConnectWith(ctx, s.home, s.signed.Service.Base, s.signed.Team, identityPinResolver, expect); err != nil {
		fmt.Fprintf(reconnectNotice, "Could not connect again with this machine's ID statement: %v\n", err)
		return false
	}
	fmt.Fprintln(reconnectNotice, "Connected again with this machine's ID statement: the team's service had recorded none for this agent.")
	return true
}

// machineStatementKept reports whether this seat is under this computer's
// machine, at another registry than its team's, and the machine now keeps a
// statement the seat can carry.
func (s *idStatementSource) machineStatementKept(ctx context.Context, teamRegistry string) bool {
	if s.identity == nil || strings.TrimSpace(s.registry) == "" || awid.SameRegistryOrigin(s.registry, teamRegistry) {
		return false
	}
	if _, _, err := s.registeredCertificate(); !errors.Is(err, standinghome.ErrRegisteredByAnother) || !s.underThisMachine() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, kept, _ := s.machineStatement(ctx)
	return kept
}
