package founderauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// SignIns lists the email sign-ins kept on this computer, each as the
// selection `aweb auth select` makes of it: one for every profile under
// the user state's founder-auth directory (ProfileHome) whose own ID is
// registered. A subject profile (SubjectProfileHome) holds a session for an
// existing person and no key, so it is no sign-in to choose, and is not
// listed. A profile that cannot be read, or is not protected, is left out:
// the list names people, it grants nothing.
// Nothing is locked or written. Sorted by email, then by ID.
func SignIns() ([]personlocal.Selection, error) {
	root, err := awconfig.PathInUserState("founder-auth")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var found []personlocal.Selection
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if s, ok := readSignIn(filepath.Join(root, entry.Name())); ok {
			found = append(found, s)
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].Address != found[j].Address {
			return found[i].Address < found[j].Address
		}
		return found[i].ID < found[j].ID
	})
	return found, nil
}

// readSignIn is the registered sign-in kept in home, as SignIns names it.
func readSignIn(home string) (personlocal.Selection, bool) {
	file := filepath.Join(home, "login.json")
	if orgcreate.CheckProtectedPath(home, true) != nil || orgcreate.CheckProtectedPath(file, false) != nil {
		return personlocal.Selection{}, false
	}
	store := awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: home, Source: awconfig.IdentityHomeFlag}, Name: "login.json"}
	raw, err := store.ReadBounded(131072)
	if err != nil {
		return personlocal.Selection{}, false
	}
	var s state
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&s) != nil || s.Version != 1 || !s.Registered || s.Subject != nil || s.Address == "" || s.ID == "" || s.IssuerDomain == "" {
		return personlocal.Selection{}, false
	}
	return personlocal.Selection{Version: 1, Kind: "hosted", ID: s.ID, Home: home, Domain: s.IssuerDomain, Origin: s.Origin, Address: s.Address, Registry: s.Registry}, true
}

// HoldsSession reports whether the sign-in kept in home holds a session
// the service could accept, as far as this computer knows: a valid session
// ID (sessionPath's test) and both deadlines parseable and ahead (accept's).
// Anything else is signed out, so nothing that needs a session is offered: aweb auth logout
// ends the session and keeps the person (Profile.Logout). Nothing is locked,
// written or asked of the service.
func HoldsSession(home string) bool {
	file := filepath.Join(home, "login.json")
	if orgcreate.CheckProtectedPath(home, true) != nil || orgcreate.CheckProtectedPath(file, false) != nil {
		return false
	}
	store := awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: home, Source: awconfig.IdentityHomeFlag}, Name: "login.json"}
	raw, err := store.ReadBounded(131072)
	if err != nil {
		return false
	}
	var s state
	if json.Unmarshal(raw, &s) != nil || s.Session == nil || !sessionToken.MatchString(s.Session.ID) {
		return false
	}
	// Both deadlines, as accept requires them of the service's answer.
	for _, at := range []string{s.Session.ExpiresAt, s.Session.IdleExpiresAt} {
		if until, err := time.Parse(time.RFC3339Nano, at); err != nil || !until.After(time.Now()) {
			return false
		}
	}
	return true
}
