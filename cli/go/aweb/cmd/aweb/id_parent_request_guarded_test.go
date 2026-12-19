package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

const requestAttempt = "4a5b6c7d-8e9f-4a0b-9c1d-2e3f4a5b6c7d"

// invitedSeat is a created seat for bindingID with the bound machine's
// guarded invitation for it, and that invitation's ID.
func (w seatBindingMembershipWorld) invitedSeat(t *testing.T, bindingID string) (map[string]any, string, string) {
	t.Helper()
	binding, key := w.createdSeatFor(t, bindingID)
	file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true))
	run := w.guardedInvite(t, w.machine.Root, file)
	if run.exit != 0 {
		t.Fatalf("invite: exit %d; %s", run.exit, run.stdout)
	}
	var out map[string]any
	if err := json.Unmarshal(run.stdout, &out); err != nil {
		t.Fatal(err)
	}
	return binding, key, out["invitation_id"].(string)
}

func (w seatBindingMembershipWorld) requestArguments(invitationID, out string) map[string]any {
	return map[string]any{"domain": w.binding.Issuer.Domain, "invitation_id": invitationID, "parent": w.binding.Issuer.ID, "out": out}
}

// guardedRequest runs the guarded request in home with the flags arguments
// name.
func (w seatBindingMembershipWorld) guardedRequest(t *testing.T, resolver awid.TXTResolver, home string, arguments map[string]any, file string) commandRun {
	t.Helper()
	return runCommandLine(t, resolver, home, "id", "parent", "request",
		"--domain", arguments["domain"].(string), "--parent", arguments["parent"].(string),
		"--invitation-id", arguments["invitation_id"].(string), "--out", arguments["out"].(string),
		"--expected-binding-file", file)
}

func outgoingRequests(t *testing.T, seat string) []*awconfig.IDOutgoingRequest {
	t.Helper()
	requests, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seat)}.Requests()
	if err != nil {
		t.Fatal(err)
	}
	return requests
}

// TestGuardedRequest is the seat's signed request against the guarded
// invitation, made once: the attempt and the exact request are kept before
// the request file is published, and the same attempt publishes only those
// bytes again.
func TestGuardedRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()

	answer := func(t *testing.T, run commandRun) map[string]any {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("exit %d; stdout %s; stderr %s", run.exit, run.stdout, run.stderr)
		}
		var out map[string]any
		if err := json.Unmarshal(run.stdout, &out); err != nil {
			t.Fatalf("stdout %q: %v", run.stdout, err)
		}
		return out
	}

	t.Run("keeps one request and publishes only its bytes", func(t *testing.T) {
		binding, key, invitation := w.invitedSeat(t, "4f607182-3c4d-4e5f-8a71-8c9d0e1f2a3b")
		seat := binding["seat_home"].(string)
		q := filepath.Join(canonicalDir(t), "request.json")
		arguments := w.requestArguments(invitation, q)
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))

		first := answer(t, w.guardedRequest(t, resolver, seat, arguments, file))
		if first["status"] != "done" || first["binding_id"] != binding["binding_id"] || first["attempt_key"] != requestAttempt ||
			first["intent_sha256"] != fileSHA256(t, file) || first["invitation_id"] != invitation || first["id"] != key {
			t.Fatalf("answer %v", first)
		}
		requests := outgoingRequests(t, seat)
		if len(requests) != 1 || requests[0].RequestID != first["request_id"] {
			t.Fatalf("kept requests %+v", requests)
		}
		want := &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: requestAttempt, IntentSHA256: fileSHA256(t, file)}
		if requests[0].Effects == nil || !reflect.DeepEqual(requests[0].Effects.Request, want) {
			t.Fatalf("kept request effects %+v", requests[0].Effects)
		}
		published, err := os.ReadFile(q)
		if err != nil || !bytes.Equal(published, []byte(requests[0].Request)) {
			t.Fatalf("published %q (%v), want the kept request", published, err)
		}

		replay := func(t *testing.T) map[string]any {
			t.Helper()
			out := answer(t, w.guardedRequest(t, failingTXTResolver{}, seat, arguments, file))
			if out["status"] != "replayed" || out["request_id"] != first["request_id"] || out["fingerprint"] != first["fingerprint"] {
				t.Fatalf("replay %v after %v", out, first)
			}
			return out
		}
		replay(t)
		if err := os.Remove(q); err != nil {
			t.Fatal(err)
		}
		replay(t)
		if again, err := os.ReadFile(q); err != nil || !bytes.Equal(again, published) {
			t.Fatalf("republished %q (%v), want the kept request", again, err)
		}
		for name, changed := range map[string][]byte{"changed": []byte("{}"), "cut short": published[:len(published)/2]} {
			t.Run("a request file "+name+" stops for inspection", func(t *testing.T) {
				if err := os.WriteFile(q, changed, 0o644); err != nil {
					t.Fatal(err)
				}
				requireGuardRefusal(t, w.guardedRequest(t, resolver, seat, arguments, file), codeSeatBindingMismatch, 2)
				if kept, _ := os.ReadFile(q); !bytes.Equal(kept, changed) {
					t.Fatal("the stop rewrote the request file")
				}
				if len(outgoingRequests(t, seat)) != 1 {
					t.Fatal("the stop made another request")
				}
			})
		}

		other := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", "5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e", w.requestArguments(invitation, filepath.Join(canonicalDir(t), "other.json")), nil, false))
		requireGuardRefusal(t, w.guardedRequest(t, resolver, seat, w.requestArguments(invitation, filepath.Join(filepath.Dir(other), "other.json")), other), codeSeatBindingMismatch, 2)
		if len(outgoingRequests(t, seat)) != 1 {
			t.Fatal("another attempt made another request")
		}
	})

	t.Run("concurrent attempts for one binding keep one request", func(t *testing.T) {
		binding, key, invitation := w.invitedSeat(t, "50718293-4d5e-4f60-9b82-9d0e1f2a3b4c")
		seat := binding["seat_home"].(string)
		dir := canonicalDir(t)
		attempts := []string{requestAttempt, "6c7d8e9f-0a1b-4c2d-9e3f-4a5b6c7d8e9f"}
		runs := make([]commandRun, len(attempts))
		var group sync.WaitGroup
		for i, attempt := range attempts {
			arguments := w.requestArguments(invitation, filepath.Join(dir, attempt+".json"))
			file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", attempt, arguments, nil, false))
			group.Add(1)
			go func(i int) {
				defer group.Done()
				runs[i] = w.guardedRequest(t, resolver, seat, arguments, file)
			}(i)
		}
		group.Wait()
		if len(outgoingRequests(t, seat)) != 1 {
			t.Fatalf("%d requests kept; runs %+v", len(outgoingRequests(t, seat)), runs)
		}
		if (runs[0].exit == 0) == (runs[1].exit == 0) {
			t.Fatalf("want exactly one attempt answered: %+v", runs)
		}
	})

	t.Run("an attempt kept while this one was checked wins under the lock", func(t *testing.T) {
		binding, key, invitation := w.invitedSeat(t, "a5c63748-92a3-44b5-80d7-4c5d6e7f8091")
		seat := binding["seat_home"].(string)
		arguments := w.requestArguments(invitation, filepath.Join(canonicalDir(t), "q.json"))
		file := writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
		afterGuardedRequestChecks = func() {
			competing := &awconfig.IDOutgoingRequest{
				RequestID: "0f1e2d3c-4b5a-4968-8776-655443322110", InvitationID: invitation, Request: "{}", State: awconfig.IDRequestOutstanding,
				Effects: &awconfig.IDRequestEffects{Request: &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: "6c7d8e9f-0a1b-4c2d-9e3f-4a5b6c7d8e9f", IntentSHA256: fileSHA256(t, file)}},
			}
			if err := (awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seat)}).Put(competing); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedRequestChecks = nil }()
		requireGuardRefusal(t, w.guardedRequest(t, resolver, seat, arguments, file), codeSeatBindingMismatch, 2)
		if requests := outgoingRequests(t, seat); len(requests) != 1 || requests[0].RequestID != "0f1e2d3c-4b5a-4968-8776-655443322110" {
			t.Fatalf("kept requests %+v, want only the competing attempt's", requests)
		}
		if _, err := os.Stat(arguments["out"].(string)); !os.IsNotExist(err) {
			t.Fatalf("the refused attempt published a request file: %v", err)
		}
	})

	t.Run("refuses before keeping a request", func(t *testing.T) {
		codes := map[string]string{
			"from a home that is not the bound seat": codeSeatBindingMismatch,
			"a parent that is not the bound machine": codeSeatBindingMismatch,
			"an existing file at out":                "error",
			"a seat already issued":                  codeSeatBindingMismatch,
		}
		for name, prepare := range map[string]func(t *testing.T) (home string, arguments map[string]any, file string){
			"from a home that is not the bound seat": func(t *testing.T) (string, map[string]any, string) {
				binding, key, invitation := w.invitedSeat(t, "61829304-5e6f-4071-8c93-0e1f2a3b4c5d")
				arguments := w.requestArguments(invitation, filepath.Join(canonicalDir(t), "q.json"))
				return w.machine.Root, arguments, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
			},
			"a parent that is not the bound machine": func(t *testing.T) (string, map[string]any, string) {
				binding, key, invitation := w.invitedSeat(t, "72930415-6f70-4182-9da4-1f2a3b4c5d6e")
				arguments := w.requestArguments(invitation, filepath.Join(canonicalDir(t), "q.json"))
				arguments["parent"] = w.binding.Person
				return binding["seat_home"].(string), arguments, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
			},
			"an existing file at out": func(t *testing.T) (string, map[string]any, string) {
				binding, key, invitation := w.invitedSeat(t, "83a41526-7081-4293-8eb5-2a3b4c5d6e7f")
				q := filepath.Join(canonicalDir(t), "q.json")
				if err := os.WriteFile(q, []byte("unrelated"), 0o644); err != nil {
					t.Fatal(err)
				}
				arguments := w.requestArguments(invitation, q)
				return binding["seat_home"].(string), arguments, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
			},
			"a seat already issued": func(t *testing.T) (string, map[string]any, string) {
				binding, key, invitation := w.invitedSeat(t, "94b52637-8192-43a4-9fc6-3b4c5d6e7f80")
				w.issueSeat(t, ctx, w.machine, binding["seat_home"].(string))
				arguments := w.requestArguments(invitation, filepath.Join(canonicalDir(t), "q.json"))
				return binding["seat_home"].(string), arguments, writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "request", requestAttempt, arguments, nil, false))
			},
		} {
			t.Run(name, func(t *testing.T) {
				home, arguments, file := prepare(t)
				var input map[string]any
				raw, err := os.ReadFile(file)
				if err != nil || json.Unmarshal(raw, &input) != nil {
					t.Fatal(err)
				}
				seat := input["binding"].(map[string]any)["seat_home"].(string)
				before := len(outgoingRequests(t, seat))
				requireGuardRefusal(t, w.guardedRequest(t, resolver, home, arguments, file), codes[name], 2)
				if len(outgoingRequests(t, seat)) != before {
					t.Fatal("the refusal kept a request")
				}
			})
		}
	})
}
