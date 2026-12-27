package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
	// Addresses is each address that the registry gives the ID.
	Addresses []string `json:"addresses,omitempty"`
	// Revoked is when its ID was ended, empty while it is not.
	Revoked string `json:"revoked_at,omitempty"`
	Reason  string `json:"reason,omitempty"`
	head    string
	// looked is whether the registry was asked for the addresses, so that none
	// means none.
	looked bool
	// team is where a server called it Name.
	team string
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
	// Unknown is each agent of the person's whose computer neither a chain nor
	// the service that let it in has shown.
	Unknown []endedAgent `json:"computer_unknown,omitempty"`
	// NotFound is each certificate the person asked to take out as well that is
	// no agent of theirs, or no longer one.
	NotFound []string `json:"also_not_found,omitempty"`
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
	// elsewhere has each membership known not to be of unknown computer, at
	// the first look.
	elsewhere map[membershipKey]bool
	// agent is what was named to be removed, when it is a permanent agent and
	// no computer.
	agent *permanentAgent
}

// membershipKey is one membership: servers of two teams can name one
// certificate ID.
type membershipKey struct{ team, certificate string }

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
	// here is this computer's ID, empty when it has none.
	here string
}

// on is whether the agent goes with the computer id. That a permanent agent
// ran there is its server's word, and its ID is too: a computer of the
// person's, this one above all, is not taken for one.
func (r ownAgentsRead) on(agent ownAgent, id string) bool {
	if agent.Computer == id || agent.DIDAW == id {
		return true
	}
	return slices.Contains(agent.RanOn, id) && agent.DIDAW != r.here &&
		!r.isComputer(agent.DIDAW)
}

// isComputer is whether any agent came through id, or ran there.
func (r ownAgentsRead) isComputer(id string) bool {
	return slices.ContainsFunc(r.agents, func(agent ownAgent) bool {
		return agent.Computer == id || slices.Contains(agent.RanOn, id)
	})
}

// permanent is the permanent agent with this ID and these addresses, or nil
// for a computer: that has no address, and agents that came through it. An
// agent that has joined no team yet is known by its address alone.
func (r ownAgentsRead) permanent(id string, addresses []string) *permanentAgent {
	for _, agent := range r.agents {
		if agent.DIDAW == id && (len(addresses) > 0 || len(agent.RanOn) > 0 && !r.isComputer(id)) {
			return &permanentAgent{ID: id, Name: agent.Alias, Addresses: addresses, looked: true, team: agent.TeamID}
		}
	}
	if len(addresses) > 0 {
		_, name, _ := strings.Cut(addresses[0], "/")
		return &permanentAgent{ID: id, Name: name, Addresses: addresses, looked: true}
	}
	return nil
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
	var err error
	if read.here, err = thisMachineID(); err != nil {
		return read, err
	}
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

func addIssued(issued []issuedID, id, name string) []issuedID {
	for i := range issued {
		if issued[i].ID == id {
			if !slices.Contains(issued[i].Names, name) {
				issued[i].Names = append(issued[i].Names, name)
			}
			return issued
		}
	}
	return append(issued, issuedID{ID: id, Names: []string{name}})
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
func executeMachineEnd(ctx context.Context, person *personSelection, confirm awid.ConfirmPrompt, named string, also []string, resolver awid.TXTResolver) (machineEndOutput, error) {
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
	if id == read.here {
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
	out := machineEndOutput{Status: "removed", ID: id, Revoked: revokedAt, NotRead: read.notRead, teams: read.teams, elsewhere: map[membershipKey]bool{}}
	if selection, err := personlocal.Selected(); err == nil && selection.Kind == "founder" && selection.ID == record.StableID {
		out.FounderKeys = true
	}
	for _, agent := range read.agents {
		out.elsewhere[membershipKey{agent.TeamID, agent.CertificateID}] = true
		switch {
		case read.on(agent, id):
			out.list(agent)
			if out.Name == "" && agent.Computer == id {
				out.Name = agent.Hostname
			}
		case agent.Computer != "" || agent.DIDAW == read.here && read.here != "":
			// Another computer's, or this one.
		case agent.DIDAW != "":
			out.Direct = addIssued(out.Direct, agent.DIDAW, agent.Alias+" in "+agent.TeamID)
		default:
			out.Unknown = append(out.Unknown, listedAgent(agent))
		}
	}
	out.include(also)
	// The registry's word on an ID, which no server of a team can change.
	addressesOf := func(id string) ([]string, error) {
		listed, err := registry.ListDIDAddressesAt(ctx, pin, id)
		if err != nil {
			return nil, fmt.Errorf("the registry could not say which address %s has: %w", id, err)
		}
		var addresses []string
		for _, address := range listed {
			addresses = append(addresses, address.Domain+"/"+address.Name)
		}
		return addresses, nil
	}
	addresses, err := addressesOf(id)
	if err != nil {
		return none, err
	}
	out.agent = read.permanent(id, addresses)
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
		if agent.Addresses, err = addressesOf(agent.ID); err != nil {
			agent.Reason = err.Error()
			continue
		}
		agent.looked = true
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
	endThis := func() (err error) {
		if out.Revoked == "" {
			out.Revoked, err = endID(id, head)
		}
		return err
	}
	// An agent's own ID goes first, a computer's last: its removal is finished
	// by running it again.
	if out.agent != nil {
		if err := endThis(); err != nil {
			return out, out.unfinishedEnd(err)
		}
	}
	// The services first: an open invitation could bring in an agent that has
	// never connected, which no server's list has.
	if err := out.askServices(ctx, person, read); err != nil {
		return out, out.unfinishedEnd(err)
	}
	out.NotFound = out.include(also)
	endAgents(ctx, person, out.Agents, resolver)
	if err := endThis(); err != nil {
		return out, out.unfinishedEnd(err)
	}
	// An agent may have come in between the list and the end of the ID, which
	// lets no more in: look again until there is nobody new.
	for range lateLooks {
		first := len(out.Agents)
		if err := out.lookAgain(ctx, person, resolver); err != nil {
			return out, fmt.Errorf("the ID is ended, but whether an agent of it came in meanwhile could not be read; run the same command again: %w", err)
		}
		if len(out.Agents) == first {
			if out.unfinished() {
				out.Status = removalPartial
			}
			return out, nil
		}
		endAgents(ctx, person, out.Agents[first:], resolver)
	}
	return out, refuse("computer_agents_keep_coming", "The ID is ended, but its teams' servers go on naming new agents of it. Run the same command again, and look at each team's members.")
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
	o.Permanent = append(o.Permanent, permanentAgent{ID: agent.DIDAW, Name: agent.Alias, team: agent.TeamID})
}

// include has the agents with these certificates taken out as the computer's
// are, in each team that names one, and returns the certificates that are none
// of the person's agents'.
func (o *machineEndOutput) include(certificates []string) (missing []string) {
	for _, certificate := range certificates {
		is := func(agent endedAgent) bool { return agent.CertificateID == certificate }
		for _, agent := range o.Unknown {
			if is(agent) {
				o.Agents = append(o.Agents, agent)
			}
		}
		o.Unknown = slices.DeleteFunc(o.Unknown, is)
		if !slices.ContainsFunc(o.Agents, is) {
			missing = append(missing, certificate)
		}
	}
	return missing
}

// unfinished is whether something of the computer may go on that the person
// did not choose to leave.
func (o machineEndOutput) unfinished() bool {
	return len(o.NotRead) > 0 || len(o.NotFound) > 0 || len(o.NotAsked) > 0 || len(o.arriving) > 0 ||
		slices.ContainsFunc(o.Agents, func(agent endedAgent) bool { return agent.Status == agentNotRemoved }) ||
		slices.ContainsFunc(o.Permanent, func(agent permanentAgent) bool { return agent.Reason != "" })
}

// askServices has each service of the person's teams take back the computer's
// open invitations, and lists the agents that it admitted from the computer and
// that no server named: one that has never connected is known to it alone. One
// that it let in before it recorded the computer is of unknown computer. One
// that the person issued themselves and invited is named by its ID, which ends
// it and has the invitation taken back.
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
		if errors.Is(err, errNoSuchRoute) && !read.hostedAt(base) {
			// An aweb server makes no invitations.
			continue
		}
		if err != nil {
			o.NotAsked = append(o.NotAsked, unansweredService{Service: base, Reason: err.Error()})
			continue
		}
		for _, one := range found.Unrecorded {
			switch one.State {
			case "leaving", "left":
				continue
			case "invited":
				if server, theirs := read.serverOf[one.TeamID]; theirs && server == base && one.DIDAW != "" && one.DIDAW != read.here {
					o.Direct = addIssued(o.Direct, one.DIDAW, one.Name+", invited to "+one.TeamID+" at "+one.InvitedAt+" and not there yet")
				}
				continue
			}
			key := membershipKey{one.TeamID, one.CertificateID}
			if o.elsewhere[key] {
				continue
			}
			o.elsewhere[key] = true
			said := ownAgentsRead{serverOf: read.serverOf, founded: read.founded}
			said.add(base, []awid.OwnAgent{{TeamID: one.TeamID, Alias: one.Name, CertificateID: one.CertificateID}})
			for _, agent := range said.agents {
				o.Unknown = append(o.Unknown, listedAgent(agent))
			}
		}
		for _, one := range found.Agents {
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

// errNoSuchRoute is a server that takes back no computer's invitations.
var errNoSuchRoute = errors.New("it cannot do that yet")

// hostedAt is whether the server at base is known to be a hosted service, which
// makes invitations: it has a team of an aweb namespace, or the person signs in
// there.
func (r ownAgentsRead) hostedAt(base string) bool {
	for team, server := range r.serverOf {
		if domain, _, err := awid.ParseTeamID(team); err == nil && server == base && isAwebHostedNamespace(domain) {
			return true
		}
	}
	selected, err := personlocal.Selected()
	if err != nil || selected.Origin == "" {
		return false
	}
	at, atErr := url.Parse(base)
	signedIn, signedInErr := url.Parse(selected.Origin)
	return atErr == nil && signedInErr == nil && at.Scheme == signedIn.Scheme && at.Host == signedIn.Host
}

// computerAgent is an agent that a service let in from a computer: admitted,
// pending (not settled), leaving or left; or invited, with its ID, when
// it was invited and no certificate yet.
type computerAgent struct {
	TeamID        string `json:"team_id"`
	Name          string `json:"name"`
	CertificateID string `json:"certificate_id"`
	DIDAW         string `json:"did_aw"`
	State         string `json:"state"`
	InvitedAt     string `json:"invited_at"`
}

// computerAgents is what a service let in: the agents from the computer, and
// the person's others for which it recorded no computer.
type computerAgents struct {
	Agents     []computerAgent `json:"agents"`
	Unrecorded []computerAgent `json:"unrecorded"`
}

func computerAgentsAt(ctx context.Context, base string, request *personRequest, computer string) (computerAgents, error) {
	var none computerAgents
	record := request.selected.record
	client, err := personClient(base, record.DIDKey, record.StableID, request.sign)
	if err != nil {
		return none, err
	}
	if err := client.SetIDChain(request.selected.chain); err != nil {
		return none, err
	}
	body, err := json.Marshal(map[string]string{"computer_id": computer})
	if err != nil {
		return none, err
	}
	response, err := client.PostAgentInvitation(ctx, awid.ComputerRemoval, body)
	if err != nil {
		return none, fmt.Errorf("it gave no answer")
	}
	var answer struct {
		computerAgents
		Code string `json:"code"`
	}
	err = json.Unmarshal(response.Body(), &answer)
	switch status := response.StatusCode(); {
	case status == http.StatusOK && err == nil && answer.Agents != nil && answer.Unrecorded != nil:
		return answer.computerAgents, nil
	case status == http.StatusNotFound && answer.Code == "":
		return none, errNoSuchRoute
	case status >= 400 && err == nil && serviceCodePattern.MatchString(answer.Code):
		return none, refuse(answer.Code, "it refused: %s", answer.Code)
	default:
		return none, fmt.Errorf("it answered with status %d and no answer this client knows", status)
	}
}

// endAgents takes each of agents out of its team, or says on it why not.
func endAgents(ctx context.Context, person *personSelection, agents []endedAgent, resolver awid.TXTResolver) {
	for i := range agents {
		agent := &agents[i]
		if err := endAgent(ctx, person, agent, resolver); err != nil {
			agent.Status, agent.Reason = agentNotRemoved, err.Error()
			if errors.Is(err, errTeamKeyElsewhere) {
				agent.Remove = removeMemberCommand(*agent)
			}
		}
	}
}

// lookAgain lists the agents of the computer that came in since the last look,
// and says what this one could not read: only a look that read everything
// shows that nobody came in.
func (o *machineEndOutput) lookAgain(ctx context.Context, person *personSelection, resolver awid.TXTResolver) error {
	request, err := openPersonRequest(ctx, person, "look for more agents of "+o.ID)
	if err != nil {
		return err
	}
	read, err := readOwnAgents(ctx, person, request, resolver)
	request.session.close()
	if err != nil {
		return err
	}
	o.NotRead = read.notRead
	asked := len(o.Permanent)
	for _, agent := range read.agents {
		if read.on(agent, o.ID) && !slices.ContainsFunc(o.Agents, func(seen endedAgent) bool {
			return seen.TeamID == agent.TeamID && seen.CertificateID == agent.CertificateID
		}) {
			o.list(agent)
		}
	}
	for i := asked; i < len(o.Permanent); i++ {
		o.Permanent[i].Reason = "it was found only after your answer; run the same command again"
	}
	return o.askServices(ctx, person, read)
}

// errTeamKeyElsewhere is a removal that only whoever holds the team's key can
// make, with a command of their own. Any other failure is tried again with the
// same command.
var errTeamKeyElsewhere = errors.New("only whoever holds its key can do this")

func (o machineEndOutput) unfinishedEnd(err error) error {
	if o.Revoked != "" {
		return fmt.Errorf("its ID is ended, but not everything of it is removed yet; run the same command again to finish: %w", err)
	}
	return fmt.Errorf("its own ID is not ended yet; run the same command again to finish: %w", err)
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
		return "", fmt.Errorf("%s: %w", agent.TeamID, errTeamKeyElsewhere)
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
	if o.agent != nil {
		text := o.agent.named() + " is taken out of its teams:\n"
		for _, agent := range o.Agents {
			text += saidf("  %s in %s\n", agent.Name, agent.TeamID)
		}
		return text + o.agent.end()
	}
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
	if o.agent != nil {
		b.WriteString(o.agent.short() + " is ended for good.\n")
	} else {
		b.WriteString(saidf("The computer %s is removed: its ID is ended.\n", o.computer()))
	}
	b.WriteString(o.agentLines())
	b.WriteString(o.permanentLines())
	if len(o.Unknown) > 0 && o.agent == nil {
		b.WriteString("\nThese agents are yours too, and aweb cannot tell which computer they run on. If one ran on that computer, take it out too:\n")
		for _, agent := range o.Unknown {
			b.WriteString(saidf("  %s in %s\n    aweb machine remove %s --also %s\n", agent.Name, agent.TeamID, shellQuoteIfNeeded(o.ID), shellQuoteIfNeeded(agent.CertificateID)))
		}
	}
	if len(o.Direct) > 0 && o.agent == nil {
		b.WriteString("\nThese are not under that computer, and aweb cannot tell where they run. If one of these ran on that computer, end it too:\n")
		for _, issued := range o.Direct {
			b.WriteString(saidf("  %s\n    aweb machine remove %s\n", strings.Join(issued.Names, ", "), shellQuoteIfNeeded(issued.ID)))
		}
	}
	for _, certificate := range o.NotFound {
		b.WriteString(saidf("\nNo agent of yours whose computer is unknown has the certificate %s, so nothing was taken out for it.\n", certificate))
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
	if o.agent != nil {
		return b.String()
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

// named is the agent as the registry knows it. Its name is a server's word, so
// one that is not its address' is said to be only that.
func (a permanentAgent) named() string {
	if slices.ContainsFunc(a.Addresses, func(address string) bool { return strings.HasSuffix(address, "/"+a.Name) }) {
		return saidf("%s (%s, %s)", a.Name, strings.Join(a.Addresses, ", "), a.ID)
	}
	if len(a.Addresses) > 0 {
		return saidf("The agent called %s in %s, whose address is %s (%s),", a.Name, a.team, strings.Join(a.Addresses, ", "), a.ID)
	}
	if !a.looked {
		return saidf("The agent called %s in %s (%s)", a.Name, a.team, a.ID)
	}
	return saidf("The agent called %s in %s, which has no address (%s),", a.Name, a.team, a.ID)
}

// short is what the registry says the agent is.
func (a permanentAgent) short() string {
	if len(a.Addresses) > 0 {
		return saidf("%s", a.Addresses[0])
	}
	return saidf("%s", a.ID)
}

func (a permanentAgent) question() string {
	return "\n" + a.named() + " ran on that computer too, and its key is there. Whoever has the computer can write as this agent and read its mail.\n" + a.end()
}

// end asks whether to end the agent's ID.
func (a permanentAgent) end() string {
	text := "End " + a.short() + " for good? "
	if len(a.Addresses) > 0 {
		text += "Its address stays your organization's. A new agent can't have this address yet. "
	} else {
		text += "A computer of yours has no address either: say no if you do not know this ID. "
	}
	return text + "This cannot be undone. [y/N] "
}

// permanentLines is each permanent agent that ran there, and whether whoever
// has the computer can still write as it.
func (o machineEndOutput) permanentLines() string {
	var b strings.Builder
	for _, agent := range o.Permanent {
		if agent.Revoked != "" {
			b.WriteString("\n" + agent.named() + " is ended for good.")
			if len(agent.Addresses) > 0 {
				b.WriteString(" Its address stays your organization's.")
			}
			b.WriteString("\n")
			continue
		}
		b.WriteString("\n" + agent.named() + " is NOT ended: whoever has the computer can still write as this agent and read its mail.")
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
				next := agent.Remove
				if next == "" {
					next = "Run the same command again."
				}
				b.WriteString(saidf("  %s in %s (%s): %s\n    %s\n", agent.Name, agent.TeamID, agent.CertificateID, agent.Reason, next))
			}
		}
	}
	return b.String()
}
