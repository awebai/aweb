package founderauth

import (
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxComputerName is how many characters of the name the service keeps.
const maxComputerName = 64

// computerName is the name a sign-in tells the service this computer has:
// one line of at most maxComputerName printable characters made from the
// host name, or empty when nothing printable is in it.
func computerName(host string) string {
	name := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, host))
	name = strings.TrimSuffix(name, ".local")
	if runes := []rune(name); len(runes) > maxComputerName {
		name = string(runes[:maxComputerName])
	}
	return strings.TrimSpace(name)
}

// startBody is the request that starts a sign-in. The computer's name goes
// with it when there is one, and the person is told so before it is sent.
func (p *Profile) startBody() (map[string]any, error) {
	body := map[string]any{"address": p.state.Address, "scopes": p.state.Scopes}
	// A computer whose name cannot be read signs in without one.
	host, _ := os.Hostname()
	name := computerName(host)
	if name == "" {
		return body, nil
	}
	show := p.options.Show
	if show == nil {
		show = os.Stderr
	}
	if _, err := fmt.Fprintf(show, "This sign-in sends this computer's name, %s, so that you can find the computer by its name in your account if you lose it.\n", name); err != nil {
		return nil, err
	}
	body["computer_name"] = name
	return body, nil
}
