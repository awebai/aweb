// Package olderclient holds, for tests, what the clients already installed
// accept in the folders they share with this one: a machine's home, a seat's
// home, a person's homes and the wake service's folder. Several versions of the
// client run on one machine, because an agent keeps the client it started with.
// An older one refuses a home that holds a name it does not know, and a file
// with a member it does not know; when that is the machine's home, its agents
// can start no agent.
//
// The lists are frozen. Add to one only when no client that lacks the entry
// runs any more.
package olderclient

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// whereToKeep is where a new file of a machine's or a seat's home is safe from
// the clients of releases 0.1.5 to 0.1.8.
const whereToKeep = "beside the home, for the machine's home through standinghome.WriteBeside. " +
	"Not at the top level: older clients refuse to open the home. " +
	"Not in team-certs/ under any name, and no new .json name in requests/, admissions/, admissions/hosted/ or id-issuance/: " +
	"the home still opens, but the older commands that list that folder refuse. "

// CheckNames fails for each name that this client allows at the top level of
// where and an older client refuses there. A client writes no other name, as
// it would refuse the home itself.
func CheckNames(t testing.TB, where string, names map[string]bool) {
	t.Helper()
	for name := range names {
		if !accepted(t, where, name) {
			t.Errorf("%s: %q is a new name. The clients already installed refuse the whole of it, and an agent keeps the client it started with. "+
				"Keep a new file "+whereToKeep+"Otherwise every running agent must first be started again with a client that knows the name; "+
				"only then add it to internal/olderclient/accepts.go", where, name)
		}
	}
}

// CheckKeys fails for each JSON member of record, the type that file is
// decoded into, that an older client refuses in it.
func CheckKeys(t testing.TB, file string, record any) {
	t.Helper()
	CheckMembers(t, file, keys(reflect.TypeOf(record), ""))
}

// CheckMembers is CheckKeys for a file whose reader has its own list of the
// members it knows.
func CheckMembers(t testing.TB, file string, members []string) {
	t.Helper()
	for _, key := range members {
		if !accepted(t, file, key) {
			t.Errorf("%s: %q is a new member. The clients already installed refuse the whole file, and an agent keeps the client it started with. "+
				"Keep it in a file of its own. In a person's home: directly in that home. In the wake service's folder: directly in it, not in registry.d/. "+
				"For a machine's or a seat's home: "+whereToKeep+"Otherwise every running agent must first be started again with a client that knows the member; "+
				"only then add it to internal/olderclient/accepts.go", file, key)
		}
	}
}

func accepted(t testing.TB, where, entry string) bool {
	t.Helper()
	known, frozen := accepts[where]
	if !frozen {
		t.Fatalf("internal/olderclient/accepts.go has no list for %s", where)
	}
	return slices.Contains(strings.Fields(known), entry)
}

var unmarshaler = reflect.TypeFor[json.Unmarshaler]()

// keys lists the members that a decoder of typ knows, each as its path from
// the top. A list adds nothing to the path and a map adds "*".
func keys(typ reflect.Type, path string) []string {
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
		typ = typ.Elem()
	}
	if typ.Kind() == reflect.Map {
		return keys(typ.Elem(), path+"*.")
	}
	if typ.Kind() != reflect.Struct || reflect.PointerTo(typ).Implements(unmarshaler) {
		return nil
	}
	var found []string
	for i := range typ.NumField() {
		field := typ.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		switch {
		case field.Anonymous && name == "":
			found = append(found, keys(field.Type, path)...)
			continue
		case !field.IsExported() || name == "-":
			continue
		case name == "":
			name = field.Name
		}
		found = append(found, path+name)
		found = append(found, keys(field.Type, path+name+".")...)
	}
	return found
}
