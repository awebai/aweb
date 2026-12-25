package foundercli

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/spf13/cobra"
)

// What a person reads before their own key is made, and what their answer
// does (aweb-fable 4d8c9569; the words decided in d1385083).
func TestTheKeyNoticeInWords(t *testing.T) {
	const lost = "If you lose it, you lose this ID, its address, your teams and your messages."
	const question = "\nPress Enter to go on, or n to stop: "
	account := "The key of your ID will be kept only on this computer. " + lost + "\n"
	browser := "To have aweb keep it for you, start in your browser instead, at https://dashboard.aweb.ai, with the same email address.\n"
	issued := "The key of your ID will be kept only in this computer's keychain. " + lost + "\n"
	domain := "The keys of your organization and of your ID will be kept only on this computer, in /keys/acme.com. Keep a copy where only you can reach it: without one, losing this computer means losing your ID and starting your organization again. Whoever has the copy can act as you.\n"
	elsewhere := "The keys of your ID and of your organization's teams will be kept only on this computer, in /keys/acme.com. Keep a copy where only you can reach it: without one, losing this computer means losing your ID. Whoever has the copy can act as you.\n"
	for name, c := range map[string]struct {
		notice   KeyNotice
		terminal string
		nobody   string
	}{
		"an email sign-in":                      {AccountKeyNotice("https://dashboard.aweb.ai"), account + browser, account},
		"an ID an organization issues":          {IssuedKeyNotice(), issued, issued},
		"an own domain":                         {DomainKeyNotice("/keys/acme.com", false), domain, domain},
		"an own domain with its key on another": {DomainKeyNotice("/keys/acme.com", true), elsewhere, elsewhere},
	} {
		t.Run(name, func(t *testing.T) {
			for typed, goesOn := range map[string]bool{"\n": true, "y\n": true, "n\n": false, "No\n": false, "what?\n": false} {
				asked := ""
				err := c.notice.Say(t.Context(), &cobra.Command{}, func(_ context.Context, question string) (string, error) {
					asked = question
					return typed, nil
				})
				if asked != "\n"+c.terminal+question {
					t.Errorf("asked %q, want %q", asked, "\n"+c.terminal+question)
				}
				var refused *founderauth.Error
				if (err == nil) != goesOn || err != nil && (!errors.As(err, &refused) || refused.Code != "own_key_declined") {
					t.Errorf("typed %q: %v", typed, err)
				}
			}
			// Nobody there: what losing the key means, and on.
			cmd := &cobra.Command{}
			var said bytes.Buffer
			cmd.SetErr(&said)
			cmd.SetIn(&bytes.Buffer{})
			if err := c.notice.Say(t.Context(), cmd, AskAtTerminal(cmd)); err != nil || said.String() != c.nobody {
				t.Errorf("with nobody there: %v, said %q, want %q", err, said.String(), c.nobody)
			}
		})
	}
}
