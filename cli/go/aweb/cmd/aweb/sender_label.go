package main

import (
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

// refuseSenderLabel refuses a target that is what an agent is shown of a sender
// whom no name reaches (packages/channel-core, shownSender): team:domain/name, a
// member of another team who has no address, or a name whose team is not known.
// Neither is ever taken for a teammate of that name or for an address.
func refuseSenderLabel(target string) error {
	target = strings.TrimSpace(target)
	team, name, slash := strings.Cut(target, "/")
	_, _, err := awid.ParseTeamID(team)
	ofTeam := slash && name != "" && err == nil && !strings.HasPrefix(target, "did:")
	if !ofTeam && !strings.HasSuffix(target, " (team not known)") {
		return nil
	}
	return usage("%s names a sender and is no address. To answer them, use the message or the chat itself: aweb mail reply <message-id>, or aweb chat send --session-id <session-id>.", target)
}
