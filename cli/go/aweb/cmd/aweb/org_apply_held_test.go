package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// heldApplies is the service's side of an apply that a held person says yes to
// in the browser (aweb-cloud docs/design/held-apply.md): it keeps what was
// asked, and answers each read with the next of states. "applied" publishes the
// asked record in the real registry first, as the service does.
type heldApplies struct {
	o       hostedOrganization
	t       *testing.T
	refuses string
	states  []map[string]any
	asked   []map[string]any
	reads   int
}

// sameJSON is whether a and b are the same as JSON, whatever Go type holds a
// number.
func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	var wire [2]string
	for i, value := range []any{a, b} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		wire[i] = string(data)
	}
	return wire[0] == wire[1]
}

const heldApplyID = "30000000-0000-4000-8000-000000000003"

// heldApplyPage is on the service's dashboard, at another origin than its API.
const heldApplyPage = "https://dashboard.example.test/applies/" + heldApplyID

func (a *heldApplies) serve() func(string, []byte, func(int, any)) bool {
	path := "/organizations/" + a.o.domain + "/applies"
	return func(what string, raw []byte, reply func(int, any)) bool {
		switch what {
		case "POST " + path:
			var asked map[string]any
			if json.Unmarshal(raw, &asked) != nil || len(asked) != 2 || asked["record"] == nil || !sameJSON(a.t, asked["base"], a.o.published(a.t)) {
				a.t.Errorf("the service was asked for %s", raw)
			}
			a.asked = append(a.asked, asked)
			if a.refuses != "" {
				reply(http.StatusConflict, map[string]any{"code": a.refuses})
				return true
			}
			reply(http.StatusAccepted, map[string]any{"apply_id": heldApplyID, "approve_url": heldApplyPage, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		case "GET " + path + "/" + heldApplyID:
			a.reads++
			now := a.states[0]
			if len(a.states) > 1 {
				a.states = a.states[1:]
			}
			if now["state"] == "applied" {
				a.o.publish(a.t, a.asked[len(a.asked)-1]["record"].(map[string]any))
			}
			reply(http.StatusOK, now)
		default:
			return false
		}
		return true
	}
}

// A person whose key the service holds applies their organization's file: the
// command asks the service, shows its page, and says that the file is applied
// once the registry holds the record. A no, a yes that came too late and a
// change that came between leave the organization as it was, each in its words.
func TestAHeldPersonAppliesTheFileByAYesInTheBrowser(t *testing.T) {
	o := hostedOrg(t, foundOrg(t))
	poll := heldInvitePoll
	heldInvitePoll = 10 * time.Millisecond
	t.Cleanup(func() { heldInvitePoll = poll })
	h := &heldPersonService{t: t, person: o.person, resolver: o.stack.TXTResolver()}
	applies := &heldApplies{o: o, t: t}
	h.door = applies.serve()
	selection := signInHeld(t, t.Context(), h)
	person := func() (*personSelection, error) {
		return &personSelection{ID: selection.ID, Domain: selection.Domain, Terminal: func() error { return nil }}, nil
	}
	apply := func(states ...map[string]any) (string, error) {
		t.Helper()
		applies.states, applies.asked, applies.reads = states, nil, 0
		var out bytes.Buffer
		err := runOrgApply(t.Context(), &out, o.stack.TXTResolver(), orgApply{person: person}, false)
		return out.String(), err
	}
	state := func(name string) map[string]any { return map[string]any{"state": name} }

	o.define(t, "  admin: { machines: { build-1: {} } }\n")
	before := o.published(t)
	// The page names the commit, so there has to be one before anybody is asked.
	if _, err := apply(); refusalCode(err) != "definition_not_committed" || len(applies.asked) != 0 {
		t.Fatalf("a file in no commit: %v, asked %d times", err, len(applies.asked))
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "aweb-org.yaml"}, {"-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "the organization"}} {
		if said, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, said)
		}
	}
	for _, c := range []struct {
		refuses, code, says string
		states              []map[string]any
	}{
		{"", "apply_declined", "You said no in the browser", []map[string]any{state("waiting"), state("declined")}},
		{"", "apply_expired", "Run the same command again", []map[string]any{state("waiting"), state("expired")}},
		{"", "apply_refused", "another apply changed the organization meanwhile", []map[string]any{state("applying"), {"state": "refused", "reason": "base_changed"}}},
		{"not_a_current_holder", "not_a_current_holder", "not a current member of the organization's admin team", nil},
	} {
		applies.refuses = c.refuses
		if out, err := apply(c.states...); refusalCode(err) != c.code || !strings.Contains(err.Error(), c.says) {
			t.Fatalf("%s: %q, %v", c.code, out, err)
		}
		if after := o.published(t); !reflect.DeepEqual(after, before) {
			t.Fatalf("%s: the record changed: %v", c.code, after)
		}
	}
	applies.refuses = ""
	// Where the output goes elsewhere, what is taken out is shown all the same.
	var shown bytes.Buffer
	if yes, err := confirmChanges(&orgPlan{record: map[string]any{"domain": o.domain}, changes: []string{"remove team crew"}, removes: []string{"remove team crew"}}, shownForThePage(&shown), true); !yes || err != nil || shown.String() != "remove team crew\n" {
		t.Fatalf("a removal in JSON: %t, %v, shown %q", yes, err, shown.String())
	}

	out, err := apply(state("waiting"), state("applying"), state("applied"))
	if err != nil || len(applies.asked) != 1 || applies.reads != 3 {
		t.Fatalf("apply: %q, %v, asked %d times and read %d times", out, err, len(applies.asked), applies.reads)
	}
	if strings.Count(out, heldApplyPage) != 1 || !strings.Contains(out, "Compare with the page:\n  Commit ") || !strings.HasSuffix(out, "Applied.\n") {
		t.Fatalf("the terminal shows:\n%s", out)
	}
	if after := o.published(t); !sameJSON(t, after, applies.asked[0]["record"]) || reflect.DeepEqual(after, before) {
		t.Fatalf("the organization is %v", after)
	}
}
