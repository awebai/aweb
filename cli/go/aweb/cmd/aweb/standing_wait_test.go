package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The first commands after a start of the service. The real one refuses them
// until it has read the registry's feed; here a front does, with its answer,
// the first request of each kind, since a test cannot hit those seconds.
func TestMailGoesOutThoughTheServiceHasJustStarted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	var behind atomic.Pointer[httputil.ReverseProxy]
	var starting atomic.Bool
	var mu sync.Mutex
	refused := map[string]bool{}
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		kind := r.Method + " " + r.URL.Path
		mu.Lock()
		refuse := starting.Load() && strings.HasPrefix(r.URL.Path, "/v1/") && !refused[kind]
		refused[kind] = refused[kind] || refuse
		mu.Unlock()
		if refuse {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"detail":{"code":"standing_unavailable","message":"Member standing cannot be checked right now (feed observation is not fresh). Retry shortly."}}`)
			return
		}
		behind.Load().ServeHTTP(w, r)
	})
	w := newTeamWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	listener, err := url.Parse(w.stack.ServerListenerURL)
	if err != nil {
		t.Fatal(err)
	}
	listener.Path = ""
	behind.Store(httputil.NewSingleHostReverseProxy(listener))
	yara, _, _ := keyedMember(t, ctx, w, "yara")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	asked, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "yara", Subject: "plans", Body: "what next?"})
	if err != nil {
		t.Fatal(err)
	}

	for what, args := range map[string][]string{
		"a first mail": {"mail", "send", "--to", "bob", "--subject", "new", "--plaintext"},
		"a reply":      {"mail", "reply", asked.MessageID, "--plaintext"},
	} {
		mu.Lock()
		clear(refused)
		mu.Unlock()
		starting.Store(true)
		run := runCommandLine(t, w.stack.TXTResolver(), yara.Root, append(args, "--body-file", bodyFile(t, what))...)
		starting.Store(false)
		if run.exit != 0 {
			t.Fatalf("%s: exit %d: %s%s", what, run.exit, run.stdout, run.stderr)
		}
		mu.Lock()
		if !refused["POST /v1/messages"] {
			t.Errorf("%s: its send was not refused, only %v", what, refused)
		}
		mu.Unlock()
	}
	inbox, err := bob.Inbox(ctx, awid.InboxParams{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(inbox.Messages) != 2 {
		t.Fatalf("bob has %d mails, want each once: %+v", len(inbox.Messages), inbox.Messages)
	}
}
