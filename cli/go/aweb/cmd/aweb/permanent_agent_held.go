package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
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
	// commit is the one at which aweb-org.yaml names the agent.
	commit string
	// apply asks for the file alone, for an agent whose yes got too old.
	apply func(context.Context) error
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
	if err := m.recordAddress(ctx, home, agent); err != nil {
		return err
	}
	if err := m.joined(ctx, home, teamID, agent); err != nil {
		return err
	}
	return m.applied(ctx, agent, invitation.ID)
}

// applied waits until the service has put the file into effect that names the
// agent, which it does once the agent is in its team. After a yes that got too
// old it asks for that alone, and never for a second agent.
func (m heldAgentMaker) applied(ctx context.Context, agent orgPermanentAgent, invitation string) error {
	read := func(ctx context.Context) (founderauth.HeldApply, error) {
		issue, err := m.held.PermanentAgentIssued(ctx, invitation)
		return issue.Apply, err
	}
	now, err := read(ctx)
	switch {
	case err != nil:
	case now.State == "waiting" || now.State == "applying" || now.State == "applied":
		err = appliedInBrowser(ctx, m.show, m.poll, m.commit, now, read)
	default:
		err = m.apply(ctx)
	}
	if err != nil {
		return stoppedAfter(agent.Address+" is made and in its team, and isn't running yet", heldAgentEnded(agent, err))
	}
	return nil
}

// heldInvitationFile is the file beside the agent's own home that keeps the
// invitation to its team until it has joined: the service gives it once.
const heldInvitationFile = "team-invitation"

// joined takes the agent into its team by an invitation that the service mints
// as the person, and connects it to the team's service. The agent accepts by its
// own key, under exactly the name that the person said yes to.
func (m heldAgentMaker) joined(ctx context.Context, home standinghome.Home, teamID string, agent orgPermanentAgent) error {
	if _, err := standinghome.LoadSignedService(home, teamID); err == nil {
		return nil
	}
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil {
		return err
	}
	served, err := heldTeamShowServer(ctx, m.person, team, domain, m.resolver)
	if err != nil {
		return err
	}
	self, err := selectStandingIdentity(home, m.resolver)
	if err != nil {
		return err
	}
	accept := globalAcceptRequest{file: standinghome.BesidePath(home.Root, heldInvitationFile), team: team, namespace: domain,
		name: agent.Name, service: served.ServerURL, subject: self.record.StableID}
	for until, minted := time.Now().Add(heldAddressLimit), false; ; {
		if _, err := os.Lstat(accept.file); errors.Is(err, fs.ErrNotExist) {
			if err := m.invited(ctx, home, teamID, accept); err != nil {
				return err
			}
			minted = true
		} else if err != nil {
			return err
		}
		out, err := executeGlobalHostedAccept(ctx, home, accept, m.resolver)
		if err != nil {
			// One that an earlier run left, and that nothing was accepted
			// with, may be too old by now: a new one is asked for, once.
			kept, readErr := readHostedAcceptIndexAt(home.Root, true)
			if minted || readErr != nil || len(kept) > 0 {
				return err
			}
			if err := os.Remove(accept.file); err != nil {
				return err
			}
			continue
		}
		if out.Status == "admitted" {
			break
		}
		if out.Status != "pending" || !time.Now().Before(until) {
			return refuse("admission_pending", "%s is yours, and it hasn't joined %s yet. It isn't running yet. Run the same command again to go on.", agent.Address, team)
		}
		if err := waitOnce(ctx, m.poll); err != nil {
			return err
		}
	}
	if _, err := executeWorkspaceConnect(ctx, home, served.ServerURL, teamID, m.resolver); err != nil {
		return err
	}
	return os.Remove(accept.file)
}

// invited has the service mint the agent's invitation to teamID, and keeps it
// in accept's file.
func (m heldAgentMaker) invited(ctx context.Context, home standinghome.Home, teamID string, accept globalAcceptRequest) error {
	agent, err := verifyPermanentAgent(ctx, home, accept.subject, accept.service, m.resolver)
	if err != nil {
		return err
	}
	prepared, err := permanentAdmissionPreparation(agent)
	if err != nil {
		return err
	}
	request, err := agentinvitation.BuildMint(prepared, agentinvitation.MintOptions{AliasHint: accept.name})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(accept.file), 0o700); err != nil {
		return err
	}
	file, err := prepareInvitationFile(accept.file)
	if err != nil {
		return err
	}
	defer file.discard()
	_, err = heldAgentInvite(ctx, m.held, m.person, &agentMint{teamID: teamID, domain: accept.namespace, team: accept.team, base: accept.service,
		name: accept.name, out: accept.file, prepared: prepared, request: request, file: file}, m.resolver)
	return err
}

// waitOnce waits for, or until ctx ends.
func waitOnce(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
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
	asked, err := m.held.PermanentAgentRequest(ctx, invitation.ID, request, m.commit)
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
		asks:     fmt.Sprintf("To make %s and put aweb-org.yaml into effect, say yes in your browser", agent.Address),
		compares: heldCompares(m.commit, fingerprint),
		subject:  agent.Address, again: "the same command", ended: heldAgentEnds,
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
		if err := waitOnce(ctx, m.poll); err != nil {
			return err
		}
	}
}

// heldAgentEnds says how an asking for a permanent agent ended without one.
var heldAgentEnds = map[string]string{
	"request_conflict":  "aweb-org.yaml was committed again since you were asked. Say no to the first request in your browser, or wait half an hour, then run the same command again.",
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

// makeHeld makes the agent of a person whose key their service holds, from the
// file that names it at a commit: one yes in the browser, and nothing asked
// here. false is for everybody else.
func (m permanentAgentMaker) makeHeld(ctx context.Context, definition *orgDefinition, record *orgPlan, team orgTeam, agent orgPermanentAgent) (bool, error) {
	held, selection, err := heldSignIn(ctx, *agent.Owner, "", m.resolver)
	if err != nil || held == nil {
		return false, heldRefusal(err)
	}
	defer held.Close()
	commit, _ := definitionCommit(ctx, definition.source).(string)
	if commit == "" {
		return true, refuse("definition_not_committed", "%s isn't made yet. Commit aweb-org.yaml, which names it, then run this again.", agent.Name)
	}
	root, home, address, err := m.place(ctx, record, team, agent)
	if err != nil {
		return true, err
	}
	if address != nil && home.State == standinghome.StateFresh {
		return true, nil // The team has it, from elsewhere: the start says how to tell where it is.
	}
	if applied, _ := record.current["definition_commit"].(string); address != nil && applied == commit && recordNames(record.current, team.TeamID, address.DIDAW) {
		return true, nil
	}
	if marker := agentRuntimeMarker(); marker != "" {
		return true, m.personRuns(marker)
	}
	if err := m.checkComputer(ctx, address == nil); err != nil {
		return true, err
	}
	if m.agreed == nil {
		if err := m.heldWaiting(ctx, definition, record, team, agent); err != nil {
			return true, err
		}
	}
	apply := func(ctx context.Context) error {
		plan, err := planOrg(ctx, m.resolver, definition)
		if err != nil {
			return err
		}
		others := beyondAgent(slices.DeleteFunc(slices.Clone(plan.changes), func(change string) bool {
			return strings.HasPrefix(change, "add permanent agent ") && recordNames(plan.record, team.TeamID, strings.Fields(change)[3])
		}), team, agent)
		if applied, _ := plan.current["definition_commit"].(string); applied != "" && len(others)+len(plan.uncompared) > 0 {
			return refuse("definition_not_applied", "aweb-org.yaml changes more than this agent now:\n%sRun aweb org apply, then this again.", shownChanges(others, *agent.Owner))
		}
		plan.record["definition_commit"] = commit
		return applyHeldOrg(ctx, held, m.out, plan)
	}
	maker := heldAgentMaker{held: held, person: selection, resolver: m.resolver, show: m.out, poll: heldInvitePoll, commit: commit, apply: apply}
	return true, maker.make(ctx, team.TeamID, agent, root)
}

// heldWaiting shows what putting a file that names the agent already into
// effect does, and refuses one that changes more than that of an applied file:
// the page in the browser can't show it.
func (m permanentAgentMaker) heldWaiting(ctx context.Context, definition *orgDefinition, record *orgPlan, team orgTeam, agent orgPermanentAgent) error {
	applied := &orgDefinition{}
	commit, _ := record.current["definition_commit"].(string)
	if commit != "" {
		var err error
		if applied, err = definitionAt(ctx, commit); err != nil {
			return refuse("definition_not_applied", "%s isn't made yet: the applied aweb-org.yaml can't be read here, so I can't tell what else would take effect. Bring this folder's Git up to date, then run this again.", agent.Name)
		}
	}
	others := beyondAgent(fileChanges(applied, definition), team, agent)
	if len(others) == 0 {
		fmt.Fprintln(m.out, onlyTheAgent)
		return nil
	}
	if commit != "" {
		return refuse("definition_not_applied", "%s isn't made yet: aweb-org.yaml changes more than this agent, and those changes aren't applied yet:\n%sRun aweb org apply for them first, or take them out, then run this again.", agent.Name, shownChanges(others, *agent.Owner))
	}
	fmt.Fprintf(m.out, "Putting aweb-org.yaml into effect also does this, for the first time:\n%s", shownChanges(others, *agent.Owner))
	return nil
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
