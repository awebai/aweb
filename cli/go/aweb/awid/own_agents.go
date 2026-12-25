package awid

import (
	"context"
	"fmt"
	"net/url"
)

// OwnAgent is a member of a team this server serves whose verified ID chain
// named the reader as the person it answers to (docs/aweb-sot.md, GET
// /v1/agents/mine). It says what the chain showed, and is no authority.
type OwnAgent struct {
	TeamID        string `json:"team_id"`
	AgentID       string `json:"agent_id"`
	Alias         string `json:"alias"`
	DIDKey        string `json:"did_key"`
	DIDAW         string `json:"did_aw"`
	CertificateID string `json:"certificate_id"`
	// Computer is the ID directly under the person in that chain; empty while
	// no chain has shown it. Hostname is what the agent reported of itself.
	Computer string `json:"computer"`
	Hostname string `json:"hostname"`
	LastSeen string `json:"last_seen"`
}

// ListOwnAgents reads every member of the server's teams that answers to the
// person this client signs as, page by page to the end.
func (c *Client) ListOwnAgents(ctx context.Context) ([]OwnAgent, error) {
	var agents []OwnAgent
	cursor := ""
	for {
		path := "/v1/agents/mine"
		if cursor != "" {
			path += "?cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Agents     []OwnAgent `json:"agents"`
			HasMore    bool       `json:"has_more"`
			NextCursor string     `json:"next_cursor"`
		}
		if err := c.Get(ctx, path, &page); err != nil {
			return nil, err
		}
		agents = append(agents, page.Agents...)
		if !page.HasMore {
			return agents, nil
		}
		// The pages are ordered by it, so one that does not advance never ends.
		if page.NextCursor <= cursor {
			return nil, fmt.Errorf("the server's list of your agents stops at %d: its next page does not advance", len(agents))
		}
		cursor = page.NextCursor
	}
}
