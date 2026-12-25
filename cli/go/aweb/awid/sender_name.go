package awid

import (
	"encoding/json"
	"strings"
)

// Only an identity with a permanent ID has an address (docs/identity.md, "Name
// and address rules"). A service gives a member without one a label of the same
// form, domain/name, that the registry may give to another identity. So that
// label routes an answer and is compared with what is signed, and no reader
// shows it: a sender without a permanent ID is shown by name and team.

// hasPermanentID reports whether one of an identity's IDs is a did:aw.
func hasPermanentID(dids ...string) bool {
	for _, did := range dids {
		if strings.HasPrefix(strings.TrimSpace(did), "did:aw:") {
			return true
		}
	}
	return false
}

// addressOf is the address that a reader shows for the identity of dids: none
// for an identity without a permanent ID, or for a label that is a bare name.
func addressOf(address string, dids ...string) string {
	if !hasPermanentID(dids...) || !strings.Contains(address, "/") {
		return ""
	}
	return address
}

// senderName is a sender's name as a member of the reader's team sees it: the
// name alone in the same team, team~name in another team of the same domain,
// and the whole team ID before the name in a team of another domain. The name
// and the team are the service's, from its member row for the sender; without
// one the name is alias, the row's, and there is no team.
func (m *SenderMembership) senderName(alias, readerTeam string) string {
	if m == nil {
		return alias
	}
	name := firstNonEmpty(m.MemberAlias, alias)
	domain, team, err := ParseTeamID(m.TeamID)
	if name == "" || err != nil || m.TeamID == readerTeam {
		return name
	}
	if readerDomain, _, err := ParseTeamID(readerTeam); err == nil && readerDomain == domain {
		return team + "~" + name
	}
	return m.TeamID + "/" + name
}

// readerTeam is the team this client reads as.
func (c *Client) readerTeam() string {
	if chain, ok := c.resolver.(*ChainResolver); ok && chain.Team != nil && chain.Team.TeamID != "" {
		return chain.Team.TeamID
	}
	return c.teamID
}

// showAddresses leaves the addresses of participants without a permanent ID
// out of the thread, and keeps the service's own to answer by. The details pair
// each participant's ID with its address. The lists beside them leave out empty
// addresses, and the reader may have joined the conversation under another
// address than the one it acts with now.
func (item *ConversationItem) showAddresses() {
	item.routeDIDs, item.routeAddresses = item.ParticipantDIDs, item.ParticipantAddresses
	if len(item.ParticipantDetails) == 0 {
		item.ParticipantAddresses = addressesByPosition(item.ParticipantAddresses, item.ParticipantDIDs)
		return
	}
	item.ParticipantAddresses, item.routeDIDs, item.routeAddresses = nil, nil, nil
	for i := range item.ParticipantDetails {
		participant := &item.ParticipantDetails[i]
		did, label := "", ""
		if participant.ParticipantRef != nil {
			did = participant.ParticipantRef.DID
		}
		if participant.Address != nil {
			label = *participant.Address
		}
		item.routeDIDs, item.routeAddresses = append(item.routeDIDs, did), append(item.routeAddresses, label)
		address := addressOf(label, did)
		if address == "" {
			participant.Address = nil
			continue
		}
		item.ParticipantAddresses = append(item.ParticipantAddresses, address)
	}
}

// addressesByPosition is addresses with those of the identities without a
// permanent ID empty, or nil when none is left. Lists that are not of one
// length name no identity for an address.
func addressesByPosition(addresses, dids []string) []string {
	if len(addresses) != len(dids) {
		return nil
	}
	shown, any := make([]string, len(addresses)), false
	for i, address := range addresses {
		shown[i] = addressOf(address, dids[i])
		any = any || shown[i] != ""
	}
	if !any {
		return nil
	}
	return shown
}

// showAddress leaves an address that is not the sender's out of the event and
// of its raw form, where a field with no text is none too.
func (ev *AgentEvent) showAddress() {
	ev.FromAddress = addressOf(ev.FromAddress, ev.FromStableID, ev.FromDID)
	var raw map[string]json.RawMessage
	if json.Unmarshal(ev.Raw, &raw) != nil {
		return
	}
	for _, field := range []string{"from_address", "last_from_address", "from_stable_id"} {
		var text string
		if value, ok := raw[field]; ok && json.Unmarshal(value, &text) == nil && (text == "" || field != "from_stable_id" && ev.FromAddress == "") {
			delete(raw, field)
		}
	}
	if shown, err := json.Marshal(raw); err == nil {
		ev.Raw = shown
	}
}
