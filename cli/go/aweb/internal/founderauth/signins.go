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
// the user state's founder-auth directory (ProfileHome) whose account was
// proved: its person, or the account alone while it has no ID yet. A subject profile (SubjectProfileHome) holds a session for an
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
	if decoder.Decode(&s) != nil || s.Version != 1 || s.Subject != nil || s.Address == "" {
		return personlocal.Selection{}, false
	}
	// A sign-in whose account was never proved is nobody's yet. One whose
	// account has no ID is listed as the account alone.
	selection := s.selection(home)
	if selection.ID == "" && (s.AccountID == "" || s.Person != nil) {
		return personlocal.Selection{}, false
	}
	return selection, true
}

// SessionStateOf says what the sign-in kept in home lets its person do, as
// far as this computer knows, read without a lock, a write or the service:
//
//   - held: a valid session ID (sessionPath's test) with both deadlines
//     parseable and ahead (accept's), which the service could accept;
//   - signed_out: no session, as aweb auth logout leaves it, or one that
//     LoginSession takes up again (a valid ID, of the saved account), so
//     signing in again recovers it;
//   - damaged: a profile that cannot be read or that login cannot decode
//     (decodeState, loadState's), or a session record Open or
//     LoginSession refuses (an invalid ID, or another account), which only
//     restoring the original state recovers.
func SessionStateOf(home string) string {
	s, err := retainedState(home)
	if err != nil {
		return "damaged"
	}
	if s.Session == nil {
		return "signed_out"
	}
	if !sessionToken.MatchString(s.Session.ID) || !uuid.MatchString(s.Session.AccountID) || (s.AccountID != "" && s.AccountID != s.Session.AccountID) {
		return "damaged"
	}
	for _, at := range []string{s.Session.ExpiresAt, s.Session.IdleExpiresAt} {
		if until, err := time.Parse(time.RFC3339Nano, at); err != nil || !until.After(time.Now()) {
			return "signed_out"
		}
	}
	return "held"
}

// IssuerDomainOf is the domain that the service of the sign-in kept at home
// makes organisations under (Profile.IssuerDomain), read without opening the
// sign-in.
func IssuerDomainOf(home string) (string, error) {
	s, err := retainedState(home)
	if err != nil {
		return "", err
	}
	return s.IssuerDomain, nil
}

// retainedState reads the sign-in kept at home, as Open would accept it.
func retainedState(home string) (*state, error) {
	file := filepath.Join(home, "login.json")
	if err := orgcreate.CheckProtectedPath(home, true); err != nil {
		return nil, err
	}
	if err := orgcreate.CheckProtectedPath(file, false); err != nil {
		return nil, err
	}
	store := awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: home, Source: awconfig.IdentityHomeFlag}, Name: "login.json"}
	raw, err := store.ReadBounded(131072)
	if err != nil {
		return nil, err
	}
	s, err := decodeState(raw)
	if err != nil {
		return nil, err
	}
	if s.AccountID != "" && !uuid.MatchString(s.AccountID) {
		return nil, errors.New("the saved sign-in names an account that cannot be meant")
	}
	return s, nil
}
