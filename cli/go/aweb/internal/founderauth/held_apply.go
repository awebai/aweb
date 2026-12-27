package founderauth

import (
	"context"
	"net/http"
	"net/url"
)

// A held person applies their organization's file by one yes in the browser:
// this computer asks with the whole record and the one it replaces, the page
// shows how they differ and at which commit, and after the yes the service has
// the person's key, which it holds, sign the ordinary request for an apply
// (aweb-aeld.153; aweb-cloud docs/design/held-apply.md). The person compares the
// commit with their terminal.

// HeldApply is what an asked apply has come to: waiting for the person's yes at
// ApproveURL, applying, applied, or ended as declined, expired or refused, with
// Reason.
type HeldApply struct {
	State      string `json:"state"`
	Reason     string `json:"reason"`
	ApproveURL string `json:"approve_url"`
}

// heldApply is a, or a refusal of an answer that this client doesn't know or
// that names no page to open. The page is on the service's dashboard, which
// may be at another origin than the service.
func heldApply(a HeldApply) (HeldApply, error) {
	known := false
	switch a.State {
	case "waiting", "applying", "applied", "declined", "expired":
		known = true
	case "refused":
		known = a.Reason != ""
	}
	if a.ApproveURL != "" {
		page, err := url.Parse(a.ApproveURL)
		known = known && err == nil && page.Scheme == "https" && page.Host != "" && page.User == nil
	}
	if !known {
		return HeldApply{}, refusal("apply_answer_invalid", "The service's answer doesn't say how putting aweb-org.yaml into effect stands. See it with aweb org plan.")
	}
	return a, nil
}

// AskApply asks for record to replace base, the organization's applied one, and
// answers the asking's ID and what it has come to. The same two again, while
// they wait, are the same asking.
func (p *Profile) AskApply(ctx context.Context, domain string, record, base map[string]any) (string, HeldApply, error) {
	path, err := p.appliesPath(domain, "")
	if err != nil {
		return "", HeldApply{}, err
	}
	var asked struct {
		ID         string `json:"apply_id"`
		ApproveURL string `json:"approve_url"`
	}
	if err := p.do(ctx, http.MethodPost, path, map[string]any{"record": record, "base": base}, false, &asked); err != nil {
		return "", HeldApply{}, err
	}
	if !uuid.MatchString(asked.ID) || asked.ApproveURL == "" {
		return "", HeldApply{}, refusal("apply_answer_invalid", "The service's answer names no page to say yes on; nothing was applied.")
	}
	now, err := heldApply(HeldApply{State: "waiting", ApproveURL: asked.ApproveURL})
	return asked.ID, now, err
}

// AppliedNow reads what the asked apply id has come to.
func (p *Profile) AppliedNow(ctx context.Context, domain, id string) (HeldApply, error) {
	path, err := p.appliesPath(domain, "/"+id)
	if err != nil {
		return HeldApply{}, err
	}
	var now HeldApply
	if err := p.do(ctx, http.MethodGet, path, nil, false, &now); err != nil {
		return HeldApply{}, err
	}
	return heldApply(now)
}

func (p *Profile) appliesPath(domain, tail string) (string, error) {
	if p.Held() == nil {
		return "", errNotHeld
	}
	return p.sessionPath("/organizations/" + url.PathEscape(domain) + "/applies" + tail)
}
