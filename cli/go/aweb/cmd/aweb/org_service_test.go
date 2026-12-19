package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// An own-domain founding ends with the service serving its teams and the
// founder connected to the first, so its first agent can start. Finishing it
// again changes nothing, and does not move its teams to another service.
func TestAFoundingsTeamsAreServed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, _ := selectedFounder(t, w)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	source := founderTeamAuthority(w.home, resolver)
	founded := orgcreate.Result{
		Status: "created", Name: "acme", Domain: w.domain, Registry: w.pin, FounderID: founder.ID, KeysDirectory: w.home,
		MainTeamID: awid.BuildTeamID(w.domain, "main"), AdminTeamID: awid.BuildTeamID(w.domain, "admin"),
	}
	previous := personAt
	personAt = func(p *personSelection) {
		p.Terminal = func() error { return errors.New("no terminal here") }
		p.Prompt = func(string) ([]byte, error) { return nil, errors.New("no keychain") }
	}
	t.Cleanup(func() { personAt = previous })
	serve := func(service string) (bool, error) {
		out := founded
		err := serveFounding(ctx, &out, service, resolver)
		if err == nil {
			connectFounding(ctx, &out, resolver, &bytes.Buffer{})
		}
		if want := map[bool]string{true: base}[out.Connected]; out.Service != want {
			t.Fatalf("says it is served at %q, not %q", out.Service, want)
		}
		return out.Connected, err
	}
	served := func(want string) {
		t.Helper()
		for _, name := range []string{"main", "admin"} {
			got, err := publishedServer(ctx, w.domain, name, resolver, source)
			var missing *teamServerRecordMissing
			if want == "" && errors.As(err, &missing) {
				continue
			}
			if err != nil || got != want {
				t.Fatalf("%s is served at %q, %v; want %q", name, got, err, want)
			}
		}
	}

	// Another registry than the hosted one says nothing of who serves it.
	if connected, err := serve(""); err != nil || connected {
		t.Fatalf("no service named: connected %t, %v", connected, err)
	}
	served("")
	unreachable := "https://localhost:1/api"
	if _, err := serve(unreachable); err == nil || !strings.HasPrefix(err.Error(), "acme is made, but its team main:"+w.domain+" could not be connected to its service: ") {
		t.Fatalf("a service out of reach: %v", err)
	}
	served("")
	for _, again := range []string{"first", "again"} {
		if connected, err := serve(base); err != nil || !connected {
			t.Fatalf("%s: connected %t, %v", again, connected, err)
		}
		served(base)
	}
	if connected, err := serve(""); err != nil || !connected {
		t.Fatalf("already served, with no service named: connected %t, %v", connected, err)
	}
	var refused *orgcreate.Error
	if _, err := serve(unreachable); !errors.As(err, &refused) || refused.Code != "team_served_elsewhere" {
		t.Fatalf("another service: %v", err)
	}
	served(base)
}

// A team the founder makes later is served where their admin team is, with
// them connected to it, so an agent can start in it.
func TestAFoundersLaterTeamIsServed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, _, run := w.mailing(t, ctx)
	noHomeSelected(t)
	for _, again := range []string{"first", "again"} {
		made := run("id", "team", "create", "--name", "crew").answer(t, "registry_url", "service_url", "status", "team_did_key", "team_id", "team_key_path")
		if made["service_url"] != w.stack.ServerURL {
			t.Fatalf("%s: the team is served at %v, want %s", again, made["service_url"], w.stack.ServerURL)
		}
	}
	serving, err := publishedServer(ctx, w.domain, "crew", w.stack.TXTResolver(), founderTeamAuthority(w.home, w.stack.TXTResolver()))
	if err != nil || serving != w.stack.ServerURL {
		t.Fatalf("the team publishes %q, %v", serving, err)
	}
	selected, err := loadHumanParent(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	membership, err := readPersonMembership(selected, awid.BuildTeamID(w.domain, "crew"))
	if err != nil || membership.awebURL == "" {
		t.Fatalf("the founder is not connected to the team: %+v, %v", membership, err)
	}
}
