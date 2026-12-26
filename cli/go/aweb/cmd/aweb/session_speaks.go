package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// unaskedCommands are the commands that an agent runs without its harness
// asking its person each time (docs/agent-commands.md): reading and answering
// its own messages. The harness's rule looks only at how a line begins, so
// what the rest of the line may name is refused here (seatSpeaksAsItself,
// openMessageFile). A command that is not here is asked of the person.
var unaskedCommands = map[string]bool{
	"aweb mail inbox": true, "aweb mail show": true, "aweb mail threads": true, "aweb mail send": true, "aweb mail reply": true,
	"aweb mail ack": true, "aweb mail draft": true, "aweb mail ask": true, "aweb mail answered": true, "aweb mail withdraw": true,
	"aweb mail state": true, "aweb mail resolve": true, "aweb mail reopen": true,
	"aweb chat pending": true, "aweb chat history": true, "aweb chat send": true, "aweb chat send-and-wait": true,
	"aweb chat send-and-leave": true, "aweb chat extend-wait": true,
	"aweb workspace status": true, "aweb who": true, "aweb contacts list": true, "aweb version": true,
}

// seatHome is the identity home of the agent in whose session this runs, as
// its start named it; "" in a person's own terminal.
func seatHome() string {
	if agentRuntimeMarker() == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(standinghome.EnvVar))
}

// seatSpeaksAsItself refuses an unasked command that names another identity
// than the session's own agent. Other commands may: the framework runs them in
// an agent's session, with the machine's home and the new agent's, when that
// agent starts a helper.
func seatSpeaksAsItself(cmd *cobra.Command) error {
	seat := seatHome()
	if seat == "" || !unaskedCommands[cmd.CommandPath()] {
		return nil
	}
	other := ""
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed && canonicalOrSame(flag.Value.String()) != canonicalOrSame(seat) {
		other = "--identity-home"
	}
	for _, name := range []string{"human", "human-domain"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			other = "--" + name
		}
	}
	if other == "" {
		return nil
	}
	return refuse("person_required", "Nothing was done: in an agent's session this command acts as the agent itself, and %s names somebody else. Leave it out. A person who means another identity runs the command in a terminal of their own.", other)
}

// readMessageFile reads the file at path that goes into a message (openMessageFile).
// In an agent's session one that holds a private key is refused.
func readMessageFile(path string) ([]byte, error) {
	file, err := openMessageFile(path)
	if err != nil {
		return nil, err
	}
	contents, err := readBounded(file, maxBodyFileBytes)
	if err == nil && seatHome() != "" && bytes.Contains(contents, []byte("PRIVATE KEY-----")) {
		return nil, keyRefusal(path)
	}
	return contents, err
}

func keyRefusal(path string) error {
	return refuse("file_is_key", "Nothing was sent. The message file '%s' holds a private key, or lies among this agent's keys. Those are never sent.", filepath.Base(path))
}

// openMessageFile opens the file at path that goes into a message. In an
// agent's session it is one of the agent's own: a regular file in its home, its
// work trees or the temporary folder, by its real path, and never a key or what
// lies beside one. What is judged is the open file, which is then read, so
// that nothing can be put in its place in between.
func openMessageFile(path string) (*os.File, error) {
	seat := seatHome()
	if seat == "" {
		return os.Open(path)
	}
	home := strings.TrimSpace(os.Getenv("OATS_INSTANCE_HOME"))
	if home == "" {
		// The agent's identity lies in its home.
		home = filepath.Dir(seat)
	}
	outside := refuse("file_outside_agent", "Nothing was sent. The message file '%s' is outside this agent's folders. If you meant to share it, copy it into the agent's home folder and try again with that copy.", filepath.Base(path))
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if real, err = filepath.Abs(real); err != nil {
		return nil, err
	}
	// Each work tree is <home>/work or in the home.
	for _, folder := range []string{home, filepath.Join(home, "work"), os.TempDir(), "/tmp"} {
		folder, err := filepath.EvalSymlinks(folder)
		if err != nil {
			continue
		}
		within, err := filepath.Rel(folder, real)
		if err != nil || !filepath.IsLocal(within) {
			continue
		}
		root, err := os.OpenRoot(folder)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		file, err := root.Open(within)
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || secondName(info) {
			_ = file.Close()
			return nil, outside
		}
		if amongKeys(folder, within) {
			_ = file.Close()
			return nil, keyRefusal(path)
		}
		return file, nil
	}
	return nil, outside
}

// amongKeys reports whether the file within folder is in an identity's or a
// grant's home, by what such a home holds, or in another place of keys.
func amongKeys(folder, within string) bool {
	keys := []string{standinghome.MarkerFile, standinghome.GrantFile, standinghome.GrantSigningKeyFile, "signing.key"}
	for dir := filepath.Dir(within); dir != "."; dir = filepath.Dir(dir) {
		if slices.Contains([]string{".aw", ".aweb-founder", "encryption-keys"}, filepath.Base(dir)) {
			return true
		}
		for _, name := range keys {
			if _, err := os.Lstat(filepath.Join(folder, dir, name)); err == nil {
				return true
			}
		}
	}
	return slices.Contains(keys, filepath.Base(within))
}

// fileInSession reports whether in is a file and this an agent's session: it
// has no path to be judged by.
func fileInSession(in io.Reader) bool {
	file, ok := in.(*os.File)
	if !ok || seatHome() == "" {
		return false
	}
	info, err := file.Stat()
	return err != nil || info.Mode().IsRegular()
}
