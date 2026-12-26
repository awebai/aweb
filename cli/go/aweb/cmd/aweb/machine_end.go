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
	// service is the server that named it.
	service string
}

// permanentAgent is an agent with an ID of its own, directly under the person,
// that ran on the computer: its key is there, and ending the computer's ID does
// not reach it.
type permanentAgent struct {
	ID   string `json:"did_aw"`
	Name string `json:"name"`
	// Revoked is when its ID was ended, empty while it is not.
	Revoked string `json:"revoked_at,omitempty"`
	Reason  string `json:"reason,omitempty"`
	head    string
}

// unreadTeam is a team whose server could not say which agents are there.
type unreadTeam struct {
	TeamID string `json:"team_id"`
	Reason string `json:"reason"`
}

// unansweredService is a service that gave no good answer, and why.
type unansweredService struct {
	Service string `json:"service"`
	Reason  string `json:"reason"`
}

type machineEndOutput struct {
	// Status is removed, or partial when an agent was not removed or a team
	// could not be read.
	Status string `json:"status"`
	ID     string `json:"did_aw"`
	Name   string `json:"name,omitempty"`
	// Revoked is when the registry ended the ID, by its own clock.
	Revoked string       `json:"revoked_at"`
	Agents  []endedAgent `json:"agents,omitempty"`
	// Permanent is each permanent agent of the person's that ran on it.
	Permanent []permanentAgent `json:"permanent_agents,omitempty"`
	// Unknown is each agent of the person's whose computer no chain has shown.
	Unknown []endedAgent `json:"computer_unknown,omitempty"`
	// Direct is each other ID the person issued themselves, which may have run
	// on the computer though it is not under it.
	Direct  []issuedID   `json:"issued_by_you,omitempty"`
	NotRead []unreadTeam `json:"teams_not_read,omitempty"`
	// NotAsked is each service that could not say, at the last look, that the
	// computer's open invitations are taken back.
	NotAsked []unansweredService `json:"services_not_asked,omitempty"`
	// FounderKeys is whether the person founded an organisation, whose keys
	// may have been on the computer.
	FounderKeys bool `json:"founder_keys,omitempty"`
	teams       []string
	// arriving is each agent whose admission its service had not settled at the
	// last look.
	arriving []endedAgent
}

// issuedID is an ID directly under the person, and what it is called in each
// team it is in.
type issuedID struct {
	ID    string   `json:"did_aw"`
	Names []string `json:"names"`
}

const agentNotRemoved = "not_removed"

// lateLooks is how often the list is read again after the ID ended, which lets
// no more agents in: a server that names new ones for ever is not followed.
const lateLooks = 5

// ownAgent is one agent of the person's, and the server that named it.
type ownAgent struct {
	awid.OwnAgent
	service string
}

// ranOn is whether the agent came through the computer id, is that computer,
// or is a permanent agent that ran there.
func (a ownAgent) ranOn(id string) bool {
	return a.Computer == id || a.DIDAW == id || slices.Contains(a.RanOn, id)
}

// ownAgentsRead is a person's agents at every server of their teams.
type ownAgentsRead struct {
	agents  []ownAgent
	teams   []string
	notRead []unreadTeam
	// serverOf is the server of each team the person has here, empty when it
	// is not known; founded is whether this computer has the keys of a
	// domain's teams.
	serverOf map[string]string
	founded  func(domain string) bool
}

// add keeps what the server at base says of the teams it serves. Its word on a
// team that is not its own could have the keys on this computer sign away
// somebody else's member. On another team that the person has left it stands:
// its removal is asked of that same server.
func (r *ownAgentsRead) add(base string, found []awid.OwnAgent) {
	for _, agent := range found {
		server, theirs := r.serverOf[agent.TeamID]
		if !theirs {
			domain, _, err := awid.ParseTeamID(agent.TeamID)
			if err != nil {
				continue
			}
			if r.founded(domain) {
				if !slices.ContainsFunc(r.notRead, func(team unreadTeam) bool { return team.TeamID == agent.TeamID }) {
					r.notRead = append(r.notRead, unreadTeam{TeamID: agent.TeamID, Reason: "an agent of yours is said to be there, and this computer does not have your membership of that team"})
				}
				continue
			}
		} else if server != base {
			continue
		}
		r.agents = append(r.agents, ownAgent{OwnAgent: agent, service: base})
	}
}

// readOwnAgents asks the server of every team the person has here, each
// server once, signing as their ID alone. A team it cannot ask is named.
func readOwnAgents(ctx context.Context, person *personSelection, request *personRequest, resolver awid.TXTResolver) (ownAgentsRead, error) {
	read := ownAgentsRead{serverOf: map[string]string{}, founded: func(domain string) bool { return foundingOf(person, domain) != "" }}
	record := request.selected.record
	state, err := awconfig.LoadTeamStateFromIdentityHome(request.selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return read, nil
	}
	if err != nil {
		return read, err
	}
	for _, installed := range state.Memberships {
		read.teams = append(read.teams, installed.TeamID)
		base, err := personTeamBase(ctx, request, installed.TeamID, resolver)
		if err != nil {
			read.notRead = append(read.notRead, unreadTeam{TeamID: installed.TeamID, Reason: err.Error()})
			// No server's word on it is taken.
			base = ""
		}
		read.serverOf[installed.TeamID] = base
	}
	asked := map[string]error{"": nil}
	for _, team := range read.teams {
		base := read.serverOf[team]
		err, done := asked[base]
		if !done {
			var found []awid.OwnAgent
			found, err = ownAgentsAt(ctx, base, record.DIDKey, record.StableID, request.sign)
			asked[base] = err
			read.add(base, found)
		}
		if err != nil {
			read.notRead = append(read.notRead, unreadTeam{TeamID: team, Reason: err.Error()})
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
	find := func(computer func(ownAgent) string) {
		for _, agent := range read.agents {
			id := computer(agent)
			if id == "" || !strings.EqualFold(strings.TrimSpace(agent.Hostname), named) {
				continue
			}
			if !slices.Contains(teams[id], agent.TeamID) {
				teams[id] = append(teams[id], agent.TeamID)
			}
			seen[id] = max(seen[id], agent.LastSeen)
		}
	}
	find(func(agent ownAgent) string { return agent.Computer })
	if len(teams) == 0 {
		// A computer that is itself in a team, and started no agent. A
		// permanent agent on it says the same host name, so this comes second.
		find(func(agent ownAgent) string {
			if agent.Computer != "" || len(agent.RanOn) > 0 {
				return ""
			}
			return agent.DIDAW
		})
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

func addIssued(issued []issuedID, agent ownAgent) []issuedID {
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
	read, err := readOwnAgents(ctx, person, request, resolver)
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
	status := idStatusAt(registry, resolver, pin)
	head, revokedAt, err := issuedComputer(ctx, status, record.Domain, id, record.StableID)
	if err != nil {
		return none, err
	}
	out := machineEndOutput{Status: "removed", ID: id, Revoked: revokedAt, NotRead: read.notRead, teams: read.teams}
	if selection, err := personlocal.Selected(); err == nil && selection.Kind == "founder" && selection.ID == record.StableID {
		out.FounderKeys = true
	}
	for _, agent := range read.agents {
		switch {
		case agent.ranOn(id):
			out.list(agent)
			if out.Name == "" && agent.Computer == id {
				out.Name = agent.Hostname
			}
		case agent.Computer != "" || agent.DIDAW == here && here != "":
			// Another computer's, or this one.
		case agent.DIDAW != "":
			out.Direct = addIssued(out.Direct, agent)
		default:
			row := listedAgent(agent)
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
	// Every question comes before the first act.
	var ends []*permanentAgent
	for i := range out.Permanent {
		agent := &out.Permanent[i]
		agent.head, agent.Revoked, err = issuedComputer(ctx, status, record.Domain, agent.ID, record.StableID)
		if err != nil {
			agent.Reason = err.Error()
			continue
		}
		if agent.Revoked != "" {
			continue
		}
		yes, err := confirm(agent.question())
		if err != nil {
			return none, err
		}
		if yes {
			ends = append(ends, agent)
		}
	}
	endID := func(id, head string) (string, error) {
		request, err := openPersonRequest(ctx, person, "end "+id)
		if err != nil {
			return "", err
		}
		defer request.session.close()
		signer := func(payload []byte) (string, []byte, error) { return request.sign(payload, "end the ID of "+id) }
		answer, err := registry.RevokeIDCertificateAt(ctx, pin, record.Domain, id, signer, &head, nil)
		if err != nil {
			return "", err
		}
		revoked, _ := answer["revoked_at"].(string)
		return revoked, nil
	}
	for _, agent := range ends {
		if agent.Revoked, err = endID(agent.ID, agent.head); err != nil {
			agent.Reason = err.Error()
		}
	}
	// The services first: an open invitation could bring in an agent that has
	// never connected, which no server's list has.
	if err := out.askServices(ctx, person, read); err != nil {
		return out, unfinishedEnd(err)
	}
	endAgents(ctx, person, out.Agents, resolver)
	if revokedAt == "" {
		if out.Revoked, err = endID(id, head); err != nil {
			return out, unfinishedEnd(err)
		}
	}
	// An agent may have come in between the list and the end of the ID, which
	// lets no more in: look again until there is nobody new.
	for range lateLooks {
		first := len(out.Agents)
		late, err := lateAgents(ctx, person, id, out.Agents, resolver)
		for _, agent := range late.agents {
			out.list(agent)
		}
		if err == nil {
			err = out.askServices(ctx, person, late)
		}
		if err != nil {
			return out, fmt.Errorf("the computer's ID is ended, but whether an agent of it came in meanwhile could not be read; run the same command again: %w", err)
		}
		if len(out.Agents) == first {
			if out.unfinished() {
				out.Status = removalPartial
			}
			return out, nil
		}
		endAgents(ctx, person, out.Agents[first:], resolver)
	}
	return out, refuse("computer_agents_keep_coming", "The computer's ID is ended, but its teams' servers go on naming new agents of it. Run the same command again, and look at each team's members.")
}

// listedAgent is agent as the answer names it, not removed yet.
func listedAgent(agent ownAgent) endedAgent {
	return endedAgent{TeamID: agent.TeamID, Name: agent.Alias, CertificateID: agent.CertificateID, Status: agentNotRemoved, service: agent.service}
}

// list puts an agent of the computer into the answer.
func (o *machineEndOutput) list(agent ownAgent) {
	o.Agents = append(o.Agents, listedAgent(agent))
	if agent.DIDAW == "" || agent.DIDAW == o.ID || agent.Computer != "" ||
		slices.ContainsFunc(o.Permanent, func(known permanentAgent) bool { return known.ID == agent.DIDAW }) {
		return
	}
	o.Permanent = append(o.Permanent, permanentAgent{ID: agent.DIDAW, Name: agent.Alias})
}

// unfinished is whether something of the computer may go on that the person
// did not choose to leave.
func (o machineEndOutput) unfinished() bool {
	return len(o.NotRead) > 0 || len(o.NotAsked) > 0 || len(o.arriving) > 0 ||
		slices.ContainsFunc(o.Agents, func(agent endedAgent) bool { return agent.Status == agentNotRemoved }) ||
		slices.ContainsFunc(o.Permanent, func(agent permanentAgent) bool { return agent.Reason != "" })
}

// askServices has each service of the person's teams take back the computer's
// open invitations, and lists the agents that it admitted from the computer and
// that no server named: one that has never connected is known to it alone.
func (o *machineEndOutput) askServices(ctx context.Context, person *personSelection, read ownAgentsRead) error {
	o.NotAsked, o.arriving = nil, nil
	var services []string
	for _, base := range read.serverOf {
		if base != "" && !slices.Contains(services, base) {
			services = append(services, base)
		}
	}
	if len(services) == 0 {
		return nil
	}
	slices.Sort(services)
	request, err := openPersonRequest(ctx, person, "take back the open invitations of "+o.ID)
	if err != nil {
		return err
	}
	defer request.session.close()
	for _, base := range services {
		found, err := computerAgentsAt(ctx, base, request, o.ID)
		if err != nil {
			o.NotAsked = append(o.NotAsked, unansweredService{Service: base, Reason: err.Error()})
			continue
		}
		for _, one := range found {
			if one.State != "admitted" && one.State != "pending" || slices.ContainsFunc(o.Agents, func(known endedAgent) bool {
				return known.TeamID == one.TeamID && known.CertificateID == one.CertificateID
			}) {
				continue
			}
			said := ownAgentsRead{serverOf: read.serverOf, founded: read.founded}
			said.add(base, []awid.OwnAgent{{TeamID: one.TeamID, Alias: one.Name, CertificateID: one.CertificateID, Computer: o.ID}})
			for _, agent := range said.agents {
				if one.State == "admitted" {
					o.list(agent)
				} else {
					o.arriving = append(o.arriving, listedAgent(agent))
				}
			}
		}
	}
	return nil
}

// computerAgent is an agent that a service let in from a computer: admitted,
// pending (not settled), leaving or left.
type computerAgent struct {
	TeamID        string `json:"team_id"`
	Name          string `json:"name"`
	CertificateID string `json:"certificate_id"`
	State         string `json:"state"`
}

func computerAgentsAt(ctx context.Context, base string, request *personRequest, computer string) ([]computerAgent, error) {
	record := request.selected.record
	client, err := personClient(base, record.DIDKey, record.StableID, request.sign)
	if err != nil {
		return nil, err
	}
	if err := client.SetIDChain(request.selected.chain); err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"computer_id": computer})
	if err != nil {
		return nil, err
	}
	response, err := client.PostAgentInvitation(ctx, awid.ComputerRemoval, body)
	if err != nil {
		return nil, fmt.Errorf("it gave no answer")
	}
	var answer struct {
		Agents []computerAgent `json:"agents"`
		Code   string          `json:"code"`
	}
	err = json.Unmarshal(response.Body(), &answer)
	switch status := response.StatusCode(); {
	case status == http.StatusOK && err == nil && answer.Agents != nil:
		return answer.Agents, nil
	case status == http.StatusNotFound && answer.Code == "":
		// An aweb server that makes no invitations has no such route.
		return nil, nil
	case status >= 400 && err == nil && serviceCodePattern.MatchString(answer.Code):
		return nil, refuse(answer.Code, "it refused: %s", answer.Code)
	default:
		return nil, fmt.Errorf("it answered with status %d and no answer this client knows", status)
	}
}

// endAgents takes each of agents out of its team, or says on it why not.
func endAgents(ctx context.Context, person *personSelection, agents []endedAgent, resolver awid.TXTResolver) {
	for i := range agents {
		agent := &agents[i]
		if err := endAgent(ctx, person, agent, resolver); err != nil {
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
	read, err := readOwnAgents(ctx, person, request, resolver)
	if err != nil {
		return read, err
	}
	read.agents = slices.DeleteFunc(read.agents, func(agent ownAgent) bool {
		return !agent.ranOn(id) || slices.ContainsFunc(known, func(seen endedAgent) bool {
			return seen.TeamID == agent.TeamID && seen.CertificateID == agent.CertificateID
		})
	})
	return read, nil
}

func unfinishedEnd(err error) error {
	return fmt.Errorf("the computer's own ID is not ended yet; run the same command again to finish: %w", err)
}

// endAgent takes one agent out of its team: with the team's key where this
// computer has it, since the person founded its organisation here, or else by
// the team's service, which can where it holds that key.
func endAgent(ctx context.Context, person *personSelection, agent *endedAgent, resolver awid.TXTResolver) error {
	domain, team, err := awid.ParseTeamID(agent.TeamID)
	if err != nil {
		return err
	}
	home := foundingOf(person, domain)
	if home == "" {
		agent.Status, err = removeOwnAgent(ctx, person, *agent)
		return err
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
func removeOwnAgent(ctx context.Context, person *personSelection, agent endedAgent) (string, error) {
	request, err := openPersonRequest(ctx, person, "take "+agent.Name+" out of "+agent.TeamID)
	if err != nil {
		return "", err
	}
	defer request.session.close()
	record := request.selected.record
	client, err := personClient(agent.service, record.DIDKey, record.StableID, request.sign)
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
	status, err := endedMembership(response, "removal", agent.TeamID, agent.CertificateID)
	var refused *refusal
	if err != nil && !errors.As(err, &refused) && response.StatusCode() == http.StatusNotFound {
		// An aweb server holds no team's key, and has no such route.
		return "", fmt.Errorf("only whoever holds the key of %s can remove it", agent.TeamID)
	}
	return status, err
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
	b.WriteString(o.permanentLines())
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
	for _, service := range o.NotAsked {
		b.WriteString(saidf("\nWhether open invitations of that computer are taken back is not known at %s: %s. Run the same command again.\n", service.Service, service.Reason))
	}
	for _, agent := range o.arriving {
		b.WriteString(saidf("\n%s was on its way into %s when that computer's ID ended. Run the same command again, to see that it did not come in.\n", agent.Name, agent.TeamID))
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

func (a permanentAgent) question() string {
	return saidf("\n%s ran on that computer too, and its key is there. Whoever has the computer can write as %s and read its mail.\nEnd %s for good? Its address stays your organization's. A new agent can't have this address yet. This cannot be undone. [y/N] ", a.Name, a.Name, a.Name)
}

// permanentLines is each permanent agent that ran there, and whether whoever
// has the computer can still write as it.
func (o machineEndOutput) permanentLines() string {
	var b strings.Builder
	for _, agent := range o.Permanent {
		if agent.Revoked != "" {
			b.WriteString(saidf("\n%s is ended for good. Its address stays your organization's.\n", agent.Name))
			continue
		}
		b.WriteString(saidf("\n%s is NOT ended: whoever has the computer can still write as %s and read its mail.", agent.Name, agent.Name))
		if agent.Reason != "" {
			b.WriteString(saidf(" It could not be ended: %s", agent.Reason))
		}
		b.WriteString(saidf(" To end it for good:\n    aweb machine remove %s\n", shellQuoteIfNeeded(agent.ID)))
	}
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
