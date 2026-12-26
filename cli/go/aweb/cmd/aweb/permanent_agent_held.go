package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// heldAgentMaker makes a permanent agent of a person whose key their service
// holds: the agent's own identity here, one yes in the browser, and the
// certificate and the address that the service then has registered for it
// (aweb-aeld.61). Nothing here holds or asks for the person's key.
type heldAgentMaker struct {
	held     *founderauth.Profile
	person   personlocal.Selection
	resolver awid.TXTResolver
	show     io.Writer
	poll     time.Duration
}

// make makes agent of teamID, whose own identity is or will be in root. The
// identity comes first and stays: the service holds the name for exactly this
// ID and key, so a run that stopped goes on only with the same ones.
func (m heldAgentMaker) make(ctx context.Context, teamID string, agent orgPermanentAgent, root string) error {
	computer, err := m.computer(ctx)
	if err != nil {
		return err
	}
	id, key, err := machineIdentity(ctx, root, m.person.Registry, m.resolver)
	if err != nil {
		return err
	}
	home, err := standinghome.Resolve("", &root)
	if err != nil {
		return err
	}
	invitation, err := m.held.PermanentAgentPrepare(ctx, teamID, founderauth.PermanentAgentAsk{Name: agent.Name, ID: id, Key: key, Machine: computer})
	if err != nil {
		return heldAgentEnded(agent, err)
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
		if err := m.signed(ctx, home, agent, key, invitation); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := m.addressed(ctx, agent, invitation.ID); err != nil {
		return err
	}
	return m.recordAddress(ctx, home, agent)
}

// computer is the ID of this computer, which the person added.
func (m heldAgentMaker) computer(ctx context.Context) (string, error) {
	root, err := machineHomePath()
	if err != nil {
		return "", err
	}
	added, err := addedMachine(ctx, root, m.person.ID, m.resolver)
	return added.ID, err
}

// signed has the person say yes to the agent in their browser, and installs the
// certificate that the service's custody then signs.
func (m heldAgentMaker) signed(ctx context.Context, home standinghome.Home, agent orgPermanentAgent, key string, invitation founderauth.MachineInvitation) error {
	_, request, err := executeIDParentRequest(home, idParentRequestInput{InvitationID: invitation.ID, Parent: m.person.ID, Domain: m.person.Domain, Retain: keptMachineRequest})
	if err != nil {
		return err
	}
	fingerprint, err := awid.IDKeyFingerprint(key)
	if err != nil {
		return err
	}
	asked, err := m.held.PermanentAgentRequest(ctx, invitation.ID, request)
	if err != nil {
		return heldAgentEnded(agent, err)
	}
	read := func(issue founderauth.PermanentAgentIssue) (founderauth.MachineIssue, error) {
		if issue.Refused != "" {
			return issue.MachineIssue, &founderauth.Error{Code: issue.Refused}
		}
		return issue.MachineIssue, nil
	}
	issue, err := read(asked)
	if err != nil {
		return heldAgentEnded(agent, err)
	}
	issue, err = approvedInBrowser(ctx, issue, heldApproval{
		fingerprint: fingerprint, show: m.show, poll: m.poll,
		asks:    fmt.Sprintf("To make %s, say yes in your browser", agent.Address),
		subject: agent.Address, again: "the same command", ended: heldAgentEnds,
		read: func(ctx context.Context) (founderauth.MachineIssue, error) {
			now, err := m.held.PermanentAgentIssued(ctx, invitation.ID)
			if err != nil {
				return founderauth.MachineIssue{}, err
			}
			return read(now)
		},
	})
	if err != nil {
		return heldAgentEnded(agent, err)
	}
	_, err = executeIDParentImport(ctx, home, issue.Response, idParentImportInput{Domain: m.person.Domain, Resolver: m.resolver})
	return err
}

// heldAddressLimit is how long a run waits for the service to have the agent's
// address registered, once the person has said yes.
const heldAddressLimit = 2 * time.Minute

// addressed waits until the service has the agent's address registered, which
// it asks for once the agent's certificate is.
func (m heldAgentMaker) addressed(ctx context.Context, agent orgPermanentAgent, invitation string) error {
	for until := time.Now().Add(heldAddressLimit); ; {
		issue, err := m.held.PermanentAgentIssued(ctx, invitation)
		if err != nil {
			return heldAgentEnded(agent, err)
		}
		switch {
		case issue.Refused != "":
			return heldAgentEnded(agent, &founderauth.Error{Code: issue.Refused})
		case issue.Address == agent.Address:
			return nil
		case issue.Address != "":
			return refuse("address_mismatch", "The service registered %s and not %s, so the agent wasn't started.", issue.Address, agent.Address)
		case !time.Now().Before(until):
			return refuse("address_pending", "%s is yours, and the service hasn't registered its address yet. It isn't running yet. Run the same command again to go on.", agent.Address)
		}
		timer := time.NewTimer(m.poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// heldAgentEnds says how an asking for a permanent agent ended without one.
var heldAgentEnds = map[string]string{
	"declined":          "Cancelled in the browser. The agent wasn't made.",
	"request_expired":   "The yes was not given in time, and the agent wasn't made. Run the same command again for a new one.",
	"not_registered":    "The agent's certificate didn't reach the registry in time. Run the same command again.",
	"not_added":         "The service didn't make the agent. Run the same command again.",
	"address_taken":     "Another agent or person of your organization has that name already. Choose another name.",
	"already_asking":    "This name is being asked for already, from another computer or an earlier run. Answer that one in your browser, or wait half an hour.",
	"address_refused":   "The registry didn't take the agent's address, and this agent can't get it any more. Choose another name.",
	"machine_not_yours": "This computer isn't among yours at the service. Run aweb machine add first, then this command again.",
	"not_a_holder":      "You can't make agents in this organization. Ask an administrator.",
	"too_many_requests": "Too many requests wait for your answer in the browser. Answer one there, then run the same command again.",
}

// heldAgentEnded is err in those words, where they say it.
func heldAgentEnded(agent orgPermanentAgent, err error) error {
	var refused *founderauth.Error
	if errors.As(err, &refused) && heldAgentEnds[refused.Code] != "" {
		return refuse(refused.Code, "%s: %s", agent.Address, heldAgentEnds[refused.Code])
	}
	return err
}

// heldAgentHome is where the own identity of the held person's agent goes.
func heldAgentHome(agent orgPermanentAgent, domain string) (string, error) {
	return awconfig.PathInUserState("permanent-agents", "homes", domain, agent.Name)
}

// recordAddress writes the agent's address into its own identity here, which
// its membership and each run read, once the registry gives that address with
// this ID and key: the service's word alone is not enough.
func (m heldAgentMaker) recordAddress(ctx context.Context, home standinghome.Home, agent orgPermanentAgent) error {
	self, err := selectStandingIdentity(home, m.resolver)
	if err != nil {
		return err
	}
	if self.record.Address == agent.Address {
		return nil
	}
	if self.record.Address != "" {
		return refuse("address_mismatch", "The identity in %s is %s and not %s.", home.Root, self.record.Address, agent.Address)
	}
	domain, name, err := parseAddress(agent.Address)
	if err != nil {
		return err
	}
	registry, err := registrysel.Client(m.resolver, self.record.RegistryURL)
	if err != nil {
		return err
	}
	pin, err := addressRegistry(ctx, registry, m.resolver, domain, self.record.RegistryURL)
	if err != nil {
		return err
	}
	registered, err := namespaceAddress(ctx, registry, pin, domain, name, self.key)
	if err != nil {
		return fmt.Errorf("read back %s: %w", agent.Address, err)
	}
	if registered.DIDAW != self.record.StableID || registered.CurrentDIDKey != self.record.DID {
		return refuse("address_mismatch", "%s is registered for another identity, so the agent wasn't started.", agent.Address)
	}
	return withHomeLock(home, func() error {
		current, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
		if err != nil {
			return err
		}
		if current.StableID != registered.DIDAW || current.DID != registered.CurrentDIDKey || current.Address != "" {
			return refuse("address_mismatch", "The identity in %s changed while its address was read. Run the same command again.", home.Root)
		}
		current.Address = agent.Address
		return standinghome.WriteIdentity(home, current, current.RegistryURL)
	})
}
