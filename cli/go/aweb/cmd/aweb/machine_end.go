package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// Ending a computer that is not at hand (aweb-aemf). A person who lost a
// computer runs this on another one of theirs. The registry lets the issuer
// of an ID revoke it (docs/id-certificates.md, "Revocation authority"), but a
// revocation alone does not stop an agent without a registered ID: whoever
// has its key leaves out the chain and works on as a plain member. So its
// agents are taken out of their teams first, and the computer's ID is revoked
// last. What each server's agents showed says which are the computer's
// (GET /v1/agents/mine); that is read before anything ends.

// endedAgent is one agent of the computer, and whether it is out of its team.
type endedAgent struct {
	TeamID        string `json:"team_id"`
	Name          string `json:"name"`
	CertificateID string `json:"certificate_id"`
	// Status is revoked, already_revoked, left, pending (the team's service
	// has recorded it) or not_removed, with why and what removes it.
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Remove string `json:"remove,omitempty"`
}

// unreadTeam is a team whose server could not say which agents are there.
type unreadTeam struct {
	TeamID string `json:"team_id"`
	Reason string `json:"reason"`
}

type machineEndOutput struct {
	Status string `json:"status"`
	ID     string `json:"did_aw"`
	Name   string `json:"name,omitempty"`
	// Revoked is when the registry ended the ID, by its own clock.
	Revoked string       `json:"revoked_at"`
	Agents  []endedAgent `json:"agents,omitempty"`
	// Unknown is each agent of the person's whose computer no chain has shown.
	Unknown []endedAgent `json:"computer_unknown,omitempty"`
	// Direct is each other ID the person issued themselves, which may have run
	// on the computer though it is not under it.
	Direct  []issuedID   `json:"issued_by_you,omitempty"`
	NotRead []unreadTeam `json:"teams_not_read,omitempty"`
	// FounderKeys is whether the person founded an organisation, whose keys
	// may have been on the computer.
	FounderKeys bool `json:"founder_keys,omitempty"`
	teams       []string
}

// issuedID is an ID directly under the person, and what it is called in each
// team it is in.
type issuedID struct {
	ID    string   `json:"did_aw"`
	Names []string `json:"names"`
}

const agentNotRemoved = "not_removed"

// ownAgentsRead is a person's agents at every server of their teams.
type ownAgentsRead struct {
	agents []awid.OwnAgent
	// service is where each team's agents were read.
	service map[string]string
	teams   []string
	notRead []unreadTeam
}

// readOwnAgents asks the server of every team the person has here, each
// server once, signing as their ID alone. A team it cannot ask is named.
func readOwnAgents(ctx context.Context, request *personRequest, resolver awid.TXTResolver) (ownAgentsRead, error) {
	read := ownAgentsRead{service: map[string]string{}}
	record := request.selected.record
	state, err := awconfig.LoadTeamStateFromIdentityHome(request.selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return read, nil
	}
	if err != nil {
		return read, err
	}
	asked := map[string]error{}
	for _, installed := range state.Memberships {
		read.teams = append(read.teams, installed.TeamID)
		base, err := personTeamBase(ctx, request, installed.TeamID, resolver)
		if err == nil {
			known, done := asked[base]
			if !done {
				var found []awid.OwnAgent
				found, known = ownAgentsAt(ctx, base, record.DIDKey, record.StableID, request.sign)
				asked[base] = known
				for _, agent := range found {
					read.service[agent.TeamID] = base
				}
				read.agents = append(read.agents, found...)
			}
			err = known
		}
		if err != nil {
			read.notRead = append(read.notRead, unreadTeam{TeamID: installed.TeamID, Reason: err.Error()})
		}
	}
	return read, nil
}

// personTeamBase is the service of the person's team: the one their
// membership records, or the one the team's server record names.
func personTeamBase(ctx context.Context, request *personRequest, teamID string, resolver awid.TXTResolver) (string, error) {
	membership, err := readPersonMembership(request.selected, teamID)
	if err != nil {
		return "", err
	}
	if membership.awebURL != "" {
		return membership.awebURL, nil
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return "", err
	}
	record := request.selected.record
	return personTeamService(ctx, resolver, "", record.StableID, membership, personTeamRead(membership, record.DIDKey, request.sign))
}

// personClient signs as the person's ID alone, with no team certificate.
func personClient(base, didKey, id string, sign awid.InteractiveSigner) (*awid.Client, error) {
	client, err := awid.NewWithInteractiveSigner(base, didKey, nil, sign)
	if err != nil {
		return nil, err
	}
	client.SetStableID(id)
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	return client, nil
}

func ownAgentsAt(ctx context.Context, base, didKey, id string, sign awid.InteractiveSigner) ([]awid.OwnAgent, error) {
	client, err := personClient(base, didKey, id, sign)
	if err != nil {
		return nil, err
	}
	agents, err := client.ListOwnAgents(ctx)
	if status, ok := awid.HTTPStatusCode(err); ok && status == http.StatusNotFound {
		return nil, fmt.Errorf("its server is too old to say which agents are yours")
	}
	return agents, err
}

// computerNamed is the ID of the person's computer that named means: an ID as
// it is, or the one computer whose agents reported that host name. The name is
// the agents' word, so it only finds an ID, which the person confirms.
func computerNamed(named string, read ownAgentsRead) (string, error) {
	named = strings.TrimSpace(named)
	if strings.HasPrefix(named, "did:aw:") {
		return named, nil
	}
	teams := map[string][]string{}
	seen := map[string]string{}
	for _, agent := range read.agents {
		if agent.Computer == "" || !strings.EqualFold(strings.TrimSpace(agent.Hostname), named) {
			continue
		}
		if !slices.Contains(teams[agent.Computer], agent.TeamID) {
			teams[agent.Computer] = append(teams[agent.Computer], agent.TeamID)
		}
		seen[agent.Computer] = max(seen[agent.Computer], agent.LastSeen)
	}
	var ids []string
	for id := range teams {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	switch len(ids) {
	case 1:
		return ids[0], nil
	case 0:
		return "", refuse("computer_not_found", "No agent of yours has said that it runs on a computer named %q, and an agent's word is the only place where aweb has that name. Give the computer's ID, which aweb machine add printed when you added it:\n\n  aweb machine remove did:aw:...", named)
	}
	lines := ""
	for _, id := range ids {
		lines += saidf("  %s, last seen %s, in %s\n", id, cmp.Or(seen[id], "never"), strings.Join(teams[id], ", "))
	}
	return "", refuse("computer_ambiguous", "%d computers of yours are named %q:\n\n%s\nGive the ID of the one to remove.", len(ids), named, lines)
}

// thisMachineID is the ID of the computer this runs on, empty when it was
// never added.
func thisMachineID() (string, error) {
	root, err := machineHomePath()
	if err != nil {
		return "", err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return identity.StableID, nil
}

func addIssued(issued []issuedID, agent awid.OwnAgent) []issuedID {
	name := agent.Alias + " in " + agent.TeamID
	for i := range issued {
		if issued[i].ID == agent.DIDAW {
			issued[i].Names = append(issued[i].Names, name)
			return issued
		}
	}
	return append(issued, issuedID{ID: agent.DIDAW, Names: []string{name}})
}

// issuedComputer is the current certificate of id at registry, and when it was
// revoked if it is. It refuses an ID that person did not issue.
func issuedComputer(ctx context.Context, status *awid.IDStatusClient, domain, id, person string) (head, revokedAt string, err error) {
	answer, err := status.FetchIDCertificateStatus(ctx, domain, map[string]any{"v": 1, "domain": domain, "ids": []any{id}})
	if err != nil {
		return "", "", fmt.Errorf("the registry could not say whose %s is, so nothing was removed: %w", id, err)
	}
	rows, _ := answer["identities"].([]any)
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if row == nil || row["id"] != id {
			continue
		}
		head, _ = row["current_certificate_id"].(string)
		revisions, _ := row["certificates"].([]any)
		for _, raw := range revisions {
			revision, _ := raw.(map[string]any)
			signed, _ := revision["signed"].(map[string]any)
			certificate, _ := signed["certificate"].(map[string]any)
			parent, _ := certificate["parent"].(map[string]any)
			if revision["superseded_at"] == nil && certificate["kind"] == "agent" && parent["kind"] == "identity" && parent["id"] == person && head != "" {
				if revocation, _ := row["revocation"].(map[string]any); revocation != nil {
					revokedAt, _ = revocation["revoked_at"].(string)
				}
				return head, revokedAt, nil
			}
		}
	}
	return "", "", refuse("not_your_computer", "%s is not the ID of a computer that you added, so nothing was removed.", id)
}

// executeMachineEnd ends the computer named, an ID or a name, as person.
func executeMachineEnd(ctx context.Context, person *personSelection, confirm awid.ConfirmPrompt, named string, resolver awid.TXTResolver) (machineEndOutput, error) {
	var none machineEndOutput
	request, err := openPersonRequest(ctx, person, "read your agents, to remove a computer")
	if err != nil {
		return none, err
	}
	open := true
	release := func() {
		if open {
			open = false
			request.session.close()
		}
	}
	defer func() { release() }()
	record := request.selected.record
	read, err := readOwnAgents(ctx, request, resolver)
	if err != nil {
		return none, err
	}
	id, err := computerNamed(named, read)
	if err != nil {
		return none, err
	}
	here, err := thisMachineID()
	if err != nil {
		return none, err
	}
	if id == here {
		return none, refuse("this_computer", "%s is the computer you are on. To remove it, run:\n\n  aweb machine remove", id)
	}
	pin := strings.TrimSpace(record.RegistryURL)
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return none, err
	}
	head, revokedAt, err := issuedComputer(ctx, idStatusAt(registry, resolver, pin), record.Domain, id, record.StableID)
	if err != nil {
		return none, err
	}
	out := machineEndOutput{Status: "removed", ID: id, Revoked: revokedAt, NotRead: read.notRead, teams: read.teams}
	if selection, err := personlocal.Selected(); err == nil && selection.Kind == "founder" && selection.ID == record.StableID {
		out.FounderKeys = true
	}
	for _, agent := range read.agents {
		row := listedAgent(agent)
		switch agent.Computer {
		case id:
			out.Agents = append(out.Agents, row)
			if out.Name == "" {
				out.Name = agent.Hostname
			}
		case "":
			row.Remove = removeMemberCommand(row)
			out.Unknown = append(out.Unknown, row)
		case agent.DIDAW:
			if agent.DIDAW != here {
				out.Direct = addIssued(out.Direct, agent)
			}
		case agent.DIDKey:
			// The person issued it themselves and it has no registered ID, so
			// only its team can end it.
			row.Remove = removeMemberCommand(row)
			out.Unknown = append(out.Unknown, row)
		}
	}
	// The founder's team key is read by a call that holds their home alone, so
	// the person's session ends before a removal and before the question.
	release()
	yes, err := confirm(out.question())
	if err != nil {
		return none, err
	}
	if !yes {
		return none, refuse("machine_remove_declined", "Nothing was removed.")
	}
	endAgents(ctx, person, read, out.Agents, resolver)
	if revokedAt == "" {
		request, err = openPersonRequest(ctx, person, "end "+id)
		if err != nil {
			return out, unfinishedEnd(err)
		}
		open = true
		signer := func(payload []byte) (string, []byte, error) { return request.sign(payload, "end the ID of "+id) }
		answer, err := registry.RevokeIDCertificateAt(ctx, pin, record.Domain, id, signer, &head, nil)
		if err != nil {
			return out, unfinishedEnd(err)
		}
		out.Revoked, _ = answer["revoked_at"].(string)
		release()
	}
	// An agent may have come in between the list and the end of the ID, which
	// lets no more in: look again until there is nobody new.
	for {
		late, err := lateAgents(ctx, person, id, out.Agents, resolver)
		if err != nil {
			return out, fmt.Errorf("the computer's ID is ended, but whether an agent of it came in meanwhile could not be read; run the same command again: %w", err)
		}
		if len(late.agents) == 0 {
			return out, nil
		}
		first := len(out.Agents)
		for _, agent := range late.agents {
			out.Agents = append(out.Agents, listedAgent(agent))
		}
		endAgents(ctx, person, late, out.Agents[first:], resolver)
	}
}

func listedAgent(agent awid.OwnAgent) endedAgent {
	return endedAgent{TeamID: agent.TeamID, Name: agent.Alias, CertificateID: agent.CertificateID, Status: agentNotRemoved}
}

// endAgents takes each of agents out of its team, or says on it why not.
func endAgents(ctx context.Context, person *personSelection, read ownAgentsRead, agents []endedAgent, resolver awid.TXTResolver) {
	for i := range agents {
		agent := &agents[i]
		if err := endAgent(ctx, person, read.service[agent.TeamID], agent, resolver); err != nil {
			agent.Status, agent.Reason, agent.Remove = agentNotRemoved, err.Error(), removeMemberCommand(*agent)
		}
	}
}

// lateAgents reads the person's agents again, and keeps those of the computer
// id that are not among known.
func lateAgents(ctx context.Context, person *personSelection, id string, known []endedAgent, resolver awid.TXTResolver) (ownAgentsRead, error) {
	request, err := openPersonRequest(ctx, person, "look for more agents of "+id)
	if err != nil {
		return ownAgentsRead{}, err
	}
	defer request.session.close()
	read, err := readOwnAgents(ctx, request, resolver)
	if err != nil {
		return read, err
	}
	read.agents = slices.DeleteFunc(read.agents, func(agent awid.OwnAgent) bool {
		return agent.Computer != id || slices.ContainsFunc(known, func(seen endedAgent) bool {
			return seen.TeamID == agent.TeamID && seen.CertificateID == agent.CertificateID
		})
	})
	return read, nil
}

func unfinishedEnd(err error) error {
	return fmt.Errorf("the computer's own ID is not ended yet; run the same command again to finish: %w", err)
}

// endAgent takes one agent out of its team: with the team's key where the
// person founded its organisation on this computer, or by the service that
// holds the key of a hosted team. Nobody else's key is on this computer.
func endAgent(ctx context.Context, person *personSelection, base string, agent *endedAgent, resolver awid.TXTResolver) error {
	domain, team, err := awid.ParseTeamID(agent.TeamID)
	if err != nil {
		return err
	}
	if isAwebHostedNamespace(domain) {
		agent.Status, err = removeOwnAgent(ctx, person, base, *agent)
		return err
	}
	home := foundingOf(person, domain)
	if home == "" {
		return fmt.Errorf("only whoever holds the key of %s can remove it", agent.TeamID)
	}
	removed, err := removeTeamMember(ctx, teamRemoveMemberRequest{Team: team, Namespace: domain, CertificateID: agent.CertificateID, agentLeaving: true}, founderTeamController(home, resolver), resolver)
	if err != nil {
		return err
	}
	agent.Status = removed.Status
	return nil
}

// removeOwnAgent asks the hosted team's service to take the person's agent
// out, signing as their ID alone: the agent answers to them, whether or not
// they are still in the team, and a certificate shown there would be judged.
func removeOwnAgent(ctx context.Context, person *personSelection, base string, agent endedAgent) (string, error) {
	request, err := openPersonRequest(ctx, person, "take "+agent.Name+" out of "+agent.TeamID)
	if err != nil {
		return "", err
	}
	defer request.session.close()
	record := request.selected.record
	client, err := personClient(base, record.DIDKey, record.StableID, request.sign)
	if err != nil {
		return "", err
	}
	if err := client.SetIDChain(request.selected.chain); err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]string{"team_id": agent.TeamID, "certificate_id": agent.CertificateID})
	if err != nil {
		return "", err
	}
	response, err := client.PostAgentInvitation(ctx, awid.AgentRemoval, body)
	if err != nil {
		return "", fmt.Errorf("the team's service gave no answer, which may have reached it: run the same command again")
	}
	return endedMembership(response, "removal", agent.TeamID, agent.CertificateID)
}

func removeMemberCommand(agent endedAgent) string {
	domain, team, _ := awid.ParseTeamID(agent.TeamID)
	return fmt.Sprintf("aweb id team remove-member --team %s --namespace %s --cert-id %s", shellQuoteIfNeeded(team), shellQuoteIfNeeded(domain), shellQuoteIfNeeded(agent.CertificateID))
}

// saidf formats text for the person's terminal. Every string in it may be the
// word of whoever has the lost computer: an agent's name, its host name, what a
// server answered. So each is escaped, and none can move the cursor, hide a
// line or add one before the person answers.
func saidf(format string, args ...any) string {
	for i, arg := range args {
		if text, ok := arg.(string); ok {
			args[i] = termtext.Line(text)
		}
	}
	return fmt.Sprintf(format, args...)
}

func (o machineEndOutput) computer() string {
	if o.Name == "" {
		return o.ID
	}
	return o.Name + " (" + o.ID + ")"
}

func (o machineEndOutput) question() string {
	text := saidf("Remove the computer %s?\n", o.computer())
	if len(o.Agents) == 0 {
		text += "No agent is known to be started on it.\n"
	} else {
		text += "Its agents are taken out of their teams:\n"
		for _, agent := range o.Agents {
			text += saidf("  %s in %s\n", agent.Name, agent.TeamID)
		}
	}
	return text + "This cannot be undone: the computer can be added again only with a new ID. [y/N] "
}

func (o machineEndOutput) lines() string {
	var b strings.Builder
	b.WriteString(saidf("The computer %s is removed: its ID is ended.\n", o.computer()))
	b.WriteString(o.agentLines())
	if len(o.Unknown) > 0 {
		b.WriteString("\nThese agents are yours too, and aweb cannot tell which computer they run on. If one ran on that computer, whoever holds its team's key removes it with:\n")
		for _, agent := range o.Unknown {
			b.WriteString(saidf("  %s in %s\n    %s\n", agent.Name, agent.TeamID, agent.Remove))
		}
	}
	if len(o.Direct) > 0 {
		b.WriteString("\nThese are not under that computer, and aweb cannot tell where they run. If one of these ran on that computer, end it too:\n")
		for _, issued := range o.Direct {
			b.WriteString(saidf("  %s\n    aweb machine remove %s\n", strings.Join(issued.Names, ", "), shellQuoteIfNeeded(issued.ID)))
		}
	}
	for _, team := range o.NotRead {
		b.WriteString(saidf("\nThe agents in %s could not be read: %s\n", team.TeamID, team.Reason))
	}
	b.WriteString("\nAn agent that never showed whose it is may be missing here. To list all members of a team:\n")
	for _, team := range o.teams {
		b.WriteString(saidf("  aweb id team members --team-id %s\n", team))
	}
	if o.FounderKeys {
		b.WriteString("\nIf your organization's keys were on that computer, this does not settle that: whoever has them can still let agents in, and replace the keys of your teams. aweb has no command yet that gives you new keys.\n")
	}
	b.WriteString("\nIf your own key was on it, whoever has it can still act as you, and aweb has no command yet that gives you a new one.\n")
	return b.String()
}

// agentLines is each agent of the computer, and whether it is out of its team.
func (o machineEndOutput) agentLines() string {
	var b strings.Builder
	left := false
	for _, agent := range o.Agents {
		switch agent.Status {
		case agentNotRemoved:
			left = true
		case "pending":
			b.WriteString(saidf("  %s in %s (%s): its team's service is removing it\n", agent.Name, agent.TeamID, agent.CertificateID))
		default:
			b.WriteString(saidf("  %s in %s (%s): removed\n", agent.Name, agent.TeamID, agent.CertificateID))
		}
	}
	if left {
		b.WriteString("\nThese are NOT removed, and whoever has the computer can go on working with them:\n")
		for _, agent := range o.Agents {
			if agent.Status == agentNotRemoved {
				b.WriteString(saidf("  %s in %s (%s): %s\n    %s\n", agent.Name, agent.TeamID, agent.CertificateID, agent.Reason, agent.Remove))
			}
		}
	}
	return b.String()
}
