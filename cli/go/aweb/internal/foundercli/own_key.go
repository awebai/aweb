package foundercli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// KeyNotice is what aweb says before it makes the key of a person's ID: what
// losing the key means, which is said to everybody, and the other way, which
// only somebody who can still stop has a use for.
type KeyNotice struct {
	Loss, Other string
}

const keyLost = "If you lose it, you lose this ID, its address, your teams and your messages."

// AccountKeyNotice is for the ID of somebody who signs in with an email
// address at the service at origin, which can keep the key of a person who
// starts in the browser.
func AccountKeyNotice(origin string) KeyNotice {
	return KeyNotice{
		Loss:  "The key of your ID will be kept only on this computer. " + keyLost,
		Other: "To have aweb keep it for you, start in your browser instead, at " + origin + ", with the same email address.",
	}
}

// IssuedKeyNotice is for an ID that an organization issues to a key in this
// computer's keychain.
func IssuedKeyNotice() KeyNotice {
	return KeyNotice{Loss: "The key of your ID will be kept only in this computer's keychain. " + keyLost}
}

// DomainKeyNotice is for the founder of an own domain, whose keys are in
// directory; with elsewhere, the domain's own key is kept on another server.
func DomainKeyNotice(directory string, elsewhere bool) KeyNotice {
	if elsewhere {
		return KeyNotice{Loss: "The keys of your ID and of your organization's teams will be kept only on this computer, in " + directory + ". Keep a copy where only you can reach it: without one, losing this computer means losing your ID. Whoever has the copy can act as you."}
	}
	return KeyNotice{Loss: "The keys of your organization and of your ID will be kept only on this computer, in " + directory + ". Keep a copy where only you can reach it: without one, losing this computer means losing your ID and starting your organization again. Whoever has the copy can act as you."}
}

// Say says the notice before the key is made. At a terminal the person goes
// on with Enter or stops, which is a refusal; ask reads their answer. With
// nobody there it goes on, after saying what losing the key means; with
// --json that is left to the answer's key_notice.
func (n KeyNotice) Say(ctx context.Context, cmd *cobra.Command, ask func(ctx context.Context, question string) (string, error)) error {
	if ask == nil {
		if asJSON, _ := cmd.Root().PersistentFlags().GetBool("json"); asJSON {
			return nil
		}
		_, err := fmt.Fprintln(cmd.ErrOrStderr(), n.Loss)
		return err
	}
	text := n.Loss + "\n"
	if n.Other != "" {
		text += n.Other + "\n"
	}
	answer, err := ask(ctx, "\n"+text+"\nPress Enter to go on, or n to stop: ")
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "", "y", "yes":
		return nil
	}
	return &founderauth.Error{Code: "own_key_declined", Message: "Stopped. Nothing was made."}
}

// AskAtTerminal reads a person's answer from cmd's input when that is a
// terminal; it is nil when nobody is there to answer.
func AskAtTerminal(cmd *cobra.Command) func(context.Context, string) (string, error) {
	file, ok := cmd.InOrStdin().(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return nil
	}
	return func(ctx context.Context, question string) (string, error) {
		if _, err := fmt.Fprint(cmd.ErrOrStderr(), question); err != nil {
			return "", err
		}
		return founderauth.ReadUntil(ctx, int(file.Fd()), func() (string, error) {
			// One byte at a time: what is typed after this line is the next
			// question's.
			return bufio.NewReaderSize(oneByte{file}, 16).ReadString('\n')
		})
	}
}

type oneByte struct{ io.Reader }

func (r oneByte) Read(p []byte) (int, error) { return r.Reader.Read(p[:min(len(p), 1)]) }
