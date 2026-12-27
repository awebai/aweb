package main

import (
	"fmt"
	"io"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/githome"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// newKeyPlace refuses dir for a new key, named file, that Git would take there.
func newKeyPlace(dir, file string) error {
	if err := githome.NewKeyPlace(filepath.Join(dir, file)); err != nil {
		return refuse("key_not_kept_out_of_git", "%v.", err)
	}
	return nil
}

// sayHoldsKey tells the person, on out, that the folder dir that they named
// holds a private key now. Where a repository is around it Git was kept from
// taking the key; where none is, only they can. An agent's own homes and what
// aweb keeps for this user are not theirs to look after.
func sayHoldsKey(out io.Writer, dir string) {
	switch filepath.Base(dir) {
	case standinghome.SeatDirName, permanentGrantDir:
		return
	}
	key := filepath.Join(dir, "signing.key")
	state, err := awconfig.DefaultUserStateDir()
	if err != nil || githome.Within(state, key) || githome.InRepository(key) {
		return
	}
	fmt.Fprintf(out, "%s holds a private key: whoever has it can act as this identity. Don't put that folder into Git, and don't share it.\n", dir)
}
