package founderauth

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxComputerName is how many characters of the name the service keeps.
const maxComputerName = 64

// computerName is the name the service is told this computer has: one line of
// at most maxComputerName printable characters made from the host name, or
// empty when nothing printable is in it.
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

// nameComputer adds this computer's name to body, a request to the service,
// when it has one, and tells the person so on show (nil is stderr) before the
// request is sent.
func nameComputer(show io.Writer, body map[string]any) error {
	// A computer whose name cannot be read goes without one.
	host, _ := os.Hostname()
	name := computerName(host)
	if name == "" {
		return nil
	}
	if show == nil {
		show = os.Stderr
	}
	if _, err := fmt.Fprintf(show, "Sending this computer's name, %s, so that you can find it by that name in your account if you lose it.\n", name); err != nil {
		return err
	}
	body["computer_name"] = name
	return nil
}
