package awid

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// memberLookupResponse is one member of the authenticated team, by key: a
// roster entry, its team and its sender_membership standing (aweb-aegq.4.9).
type memberLookupResponse struct {
	AgentView
	TeamID   string `json:"team_id"`
	Standing string `json:"standing"`
}

// errMemberLookupUnsupported is a server without the member lookup routes:
// it answers 404 or 405 without the member_not_found code.
var errMemberLookupUnsupported = errors.New("member lookup is not served")

// TeamMemberByAlias is the authenticated team's current member with this
// alias, read by key. found is false only for a server's definitive "no
// current member" (member_not_found) or a member whose certificate is not
// in standing, which the roster does not list either. A server without the
// lookup routes is answered from its roster, as before.
func (c *Client) TeamMemberByAlias(ctx context.Context, alias string) (AgentView, bool, error) {
	alias = strings.TrimSpace(alias)
	return c.teamMember(ctx, "/v1/agents/by-alias/"+url.PathEscape(alias), func(agent AgentView) bool {
		return strings.TrimSpace(agent.Alias) == alias
	})
}

// TeamMemberByDID is the authenticated team's current member with this
// did:key or did:aw, read by key, under TeamMemberByAlias's rules.
func (c *Client) TeamMemberByDID(ctx context.Context, did string) (AgentView, bool, error) {
	did = strings.TrimSpace(did)
	return c.teamMember(ctx, "/v1/agents/by-did/"+url.PathEscape(did), func(agent AgentView) bool {
		return strings.TrimSpace(agent.DIDKey) == did || strings.TrimSpace(agent.DIDAW) == did
	})
}

func (c *Client) teamMember(ctx context.Context, path string, onRoster func(AgentView) bool) (AgentView, bool, error) {
	if !c.memberLookupUnsupported.Load() {
		agent, found, err := c.lookupMember(ctx, path)
		if !errors.Is(err, errMemberLookupUnsupported) {
			return agent, found, err
		}
		c.memberLookupUnsupported.Store(true)
	}
	resp, err := c.ListAgents(ctx)
	if err != nil {
		return AgentView{}, false, err
	}
	for _, agent := range resp.Agents {
		if onRoster(agent) {
			return agent, true, nil
		}
	}
	return AgentView{}, false, nil
}

// MemberUnreadError is a read of a team's member that nobody answered now: the
// service failed or was not reached, or could not say whether the member is
// still in the team. It does not say that there is no such member. A send that
// needed the read was not made, and can be tried again.
type MemberUnreadError struct{ Err error }

func (e *MemberUnreadError) Error() string { return e.Err.Error() }

func (e *MemberUnreadError) Unwrap() error { return e.Err }

func (c *Client) lookupMember(ctx context.Context, path string) (AgentView, bool, error) {
	var out memberLookupResponse
	err := c.DoWithHeaders(ctx, http.MethodGet, path, nil, &out, map[string]string{"Cache-Control": "no-cache"})
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		code, _ := responseDetail(apiErr.Body)
		switch {
		case apiErr.StatusCode == http.StatusNotFound && code == "member_not_found":
			return AgentView{}, false, nil
		case apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusMethodNotAllowed:
			return AgentView{}, false, errMemberLookupUnsupported
		}
	}
	if err != nil {
		if RegistryUnavailable(err) {
			err = &MemberUnreadError{Err: err}
		}
		return AgentView{}, false, err
	}
	if strings.TrimSpace(out.TeamID) != strings.TrimSpace(c.TeamID()) {
		return AgentView{}, false, errors.New("member lookup answered for another team")
	}
	switch out.Standing {
	case "active":
	case "inactive":
		return AgentView{}, false, nil
	default:
		return AgentView{}, false, &MemberUnreadError{Err: fmt.Errorf("whether %s is still a member of the team could not be checked now", out.Alias)}
	}
	agent := out.AgentView
	if agent.EncryptionKey != nil {
		if err := agent.VerifyEncryptionKey(time.Now().UTC()); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: agent %s: invalid_encryption_key_assertion: %v; encryption key unavailable\n", agent.Alias, err)
			agent.encryptionKeyRejected = true
			agent.EncryptionKey = nil
		}
	}
	return agent, true, nil
}
