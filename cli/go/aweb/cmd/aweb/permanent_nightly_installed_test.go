//go:build linux || darwin

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A permanent agent that a schedule names works by itself: the computer's own
// timer starts it at its time, twice here, each time under the same address
// and with a grant of its own, and each time the mail that came while it was
// stopped reaches it by itself and it answers. Nobody starts it and nobody
// ticks: `aweb machine add` set the timer.
//
// It runs where TestInstalledPairMakesAPermanentAgentByOneYes does, by the
// same inputs, in a run of its own. What keeps an agent always on is in
// TestInstalledPairRunsAPermanentAgent.
func TestInstalledPairsTimerRunsAPermanentAgentEachNight(t *testing.T) {
	p := newInstalledPerson(t, 15*time.Minute)
	writeFileMode(t, filepath.Join(p.markers, "stays"), "", 0o600)
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(p.ctx, "git", append([]string{"-C", p.w.directory, "-c", "user.name=journey", "-c", "user.email=journey@example.test"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	file := filepath.Join(p.w.directory, "aweb-org.yaml")
	applied := func(definition string) {
		t.Helper()
		writeFileMode(t, file, definition, 0o644)
		git("add", "aweb-org.yaml")
		git("commit", "-qm", "the organization")
		if said, err := (foundedOrg{p.w}).apply(t, p.w.home); err != nil {
			t.Fatalf("apply: %q, %v", said, err)
		}
	}
	git("init", "-q")
	git("remote", "add", "origin", "https://github.com/acme/org.git")
	applied("organization: " + p.w.domain + "\nteams:\n  admin: {}\n  main:\n    souls: [aweb-agent]\n    machines: {build-1: {}}\n")
	writeFileMode(t, filepath.Join(p.w.directory, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: main/build-1\n", 0o644)

	const name = "librarian"
	h := newHearing(t, p)
	h.made(name)
	place := h.place(name)
	address := func() string {
		t.Helper()
		var record struct {
			CapabilityMeta map[string]struct{ Binding struct{ Address string } }
		}
		data, err := os.ReadFile(filepath.Join(place, "instance.json"))
		if err != nil || json.Unmarshal(data, &record) != nil {
			t.Fatalf("the record of %s: %v %s", name, err, data)
		}
		return record.CapabilityMeta["aweb.messaging"].Binding.Address
	}
	// ends stops it and writes it a mail; the grant that it had is read before,
	// since from the stop on the timer may start it. The mail's word and ID, and
	// that grant.
	ends := func(night string) (body, id, grant string) {
		t.Helper()
		grant = h.grant(name).GrantID
		p.installed(p.w.directory, "stop", name, "--json")
		body = "oats-of-the-" + night + "-night"
		var sent sendAnswer
		if raw := h.writes("mail", "send", "--plaintext", "--to", name, "--subject", body, "--body", body, "--json"); json.Unmarshal(raw, &sent) != nil || sent.MessageID == "" {
			t.Fatalf("write to the stopped agent: %s", raw)
		}
		return body, sent.MessageID, grant
	}
	lives := address()
	if lives != p.w.domain+"/"+name {
		t.Fatalf("%s is at %q", name, lives)
	}
	body, mail, last := ends("first")
	// In place of each night, each minute.
	definition, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	applied(strings.TrimRight(string(definition), "\n") + "\n    automations:\n      nightly: {permanent-agent: " + name + ", runs: build-1, schedule: \"* * * * *\"}\n")
	p.installed(p.w.directory, "machine", "add", "--json")

	nights := []map[string]string{}
	p.receipt["nights"] = nights
	for _, night := range []string{"first", "second"} {
		if night == "second" {
			body, mail, last = ends(night)
		}
		// The timer starts it, at the next minute that it finds the file.
		began := time.Now()
		run := h.grant(name)
		for ; run.GrantID == last; run = h.grant(name) {
			if time.Since(began) > 5*time.Minute {
				p.receipt["schedule"] = string(p.installed(p.w.directory, "schedule", "show", "main/nightly", "--json"))
				t.Fatalf("the %s night: the timer did not start %s in five minutes", night, name)
			}
			time.Sleep(time.Second)
		}
		started := time.Since(began).Round(time.Second).String()
		if now := address(); now != lives {
			t.Fatalf("the %s night it is at %s, and was at %s", night, now, lives)
		}
		for until := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
			heard, _ := os.ReadFile(filepath.Join(p.markers, "heard-claude"))
			if strings.Contains(string(heard), body) {
				break
			}
			if time.Now().After(until) {
				deaf, _ := os.ReadFile(filepath.Join(p.markers, "deaf-claude"))
				t.Fatalf("the %s night: the mail that waited did not reach it in a minute; its program said: %s", night, deaf)
			}
		}
		// It answers, under this run's grant, and the one who wrote has it.
		answer := "read, the " + night + " night"
		p.installed(place, "--identity-home", run.GrantHome, "--team", h.team, "mail", "reply", mail, "--body", answer, "--json")
		if inbox := string(h.writes("mail", "inbox", "--show-all", "--json")); !strings.Contains(inbox, answer) || !strings.Contains(inbox, lives) {
			t.Fatalf("the %s night's answer: %s", night, inbox)
		}
		nights = append(nights, map[string]string{"grant": run.GrantID, "address": lives, "started_after": started, "mail": "arrived and answered"})
		p.receipt["nights"] = nights
	}
	if nights[0]["grant"] == nights[1]["grant"] {
		t.Fatalf("both nights had the grant %s", nights[0]["grant"])
	}
}
