package main

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A removed member's send says they were removed, and what they can do, not
// to retry or to spell the recipient another way (aweb-aejm): the registry
// refused the sender's own member standing, as their certificate is revoked
// (awid routes/teams.py, 409 "Certificate has been revoked"). The chain is
// the one a send printed on 0.1.6: member standing, then the fetch of the
// exact member statement, then the registry's answer. Any other failed
// lookup keeps aw's text.
func TestARemovedSenderIsToldTheyWereRemoved(t *testing.T) {
	standing := func(status int, detail string) error {
		return fmt.Errorf("team member by alias: %w", &awid.MemberStandingError{
			Err: fmt.Errorf("fetch exact member statement: %w", &awid.RegistryError{StatusCode: status, Detail: detail}),
		})
	}
	team := messaging{Service: standinghome.Service{Team: "main:awebai.org"}}
	person := team
	person.person = &humanSigningSession{}

	revoked := standing(http.StatusConflict, "Certificate has been revoked")
	for _, c := range []struct {
		name string
		via  messaging
		want string
	}{
		{"a person", person, "You were removed from the team main:awebai.org, so nothing can be sent as its member. To take part in it again, ask one of its admins to invite you back."},
		{"an agent", team, "This agent was removed from the team main:awebai.org, so nothing can be sent as its member. To take part in it again, one of the team's admins must add it back."},
	} {
		err := recipientLookupError(c.via, "founder", "agent list", revoked)
		if err.Error() != c.want {
			t.Errorf("%s: got %q\nwant %q", c.name, err.Error(), c.want)
		}
		var registry *awid.RegistryError
		if !errors.As(err, &registry) || registry.StatusCode != http.StatusConflict {
			t.Errorf("%s: the registry's answer is not kept as the cause: %v", c.name, err)
		}
	}

	for name, err := range map[string]error{
		"another registry answer": standing(http.StatusServiceUnavailable, "try later"),
		"a revoked recipient":     fmt.Errorf("lookup: %w", &awid.RegistryError{StatusCode: http.StatusConflict, Detail: "Certificate has been revoked"}),
		"a network failure":       errors.New("dial tcp: connection refused"),
	} {
		got := recipientLookupError(person, "founder", "agent list", err).Error()
		want := fmt.Sprintf("cannot confirm recipient %q: agent list lookup failed: %v; retry or use the recipient's full address or DID", "founder", err)
		if got != want {
			t.Errorf("%s: got %q\nwant %q", name, got, want)
		}
	}
}
