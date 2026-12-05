package awid

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func organisationOperationsAuthority(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "vectors", "organisation-operations-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOrganisationOperationsEmbedIsTheRootAuthority(t *testing.T) {
	authority := organisationOperationsAuthority(t)
	if !bytes.Equal(organisationOperationsData, authority) {
		t.Fatal("embedded catalogue differs from docs/vectors/organisation-operations-v1.json")
	}
	if len(authority) != 180 || !bytes.HasSuffix(authority, []byte("}\n")) {
		t.Fatalf("authority is %d bytes", len(authority))
	}
	if got := sha256Hex(authority); got != OrganisationOperationsSHA256 {
		t.Fatalf("authority digest %s, constant %s", got, OrganisationOperationsSHA256)
	}
	if OrganisationOperationsEdition != 1 {
		t.Fatalf("edition %d", OrganisationOperationsEdition)
	}
}

func TestOrganisationOperationsAreTheTenSortedNamesAsAFreshCopy(t *testing.T) {
	want := []string{"admins.admit", "admins.remove", "agents.create", "ids.revoke", "members.admit", "members.remove", "teams.create", "teams.delete", "teams.rotate", "teams.visibility"}
	got, err := OrganisationOperations()
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("OrganisationOperations() = %v, %v", got, err)
	}
	got[0] = "changed.by_caller"
	again, err := OrganisationOperations()
	if err != nil || !slices.Equal(again, want) {
		t.Fatalf("a caller's change reached the catalogue: %v, %v", again, err)
	}
}

func TestKnownOrganisationOperation(t *testing.T) {
	if known, err := KnownOrganisationOperation("teams.rotate"); !known || err != nil {
		t.Fatalf("teams.rotate: %v, %v", known, err)
	}
	for _, name := range []string{"teams.rotat", "people.invite", "org.apply", "TEAMS_ROTATE", ""} {
		if known, err := KnownOrganisationOperation(name); known || err != nil {
			t.Fatalf("%q: %v, %v", name, known, err)
		}
	}
}

func requireCatalogueUnavailable(t *testing.T, label string, data []byte, digest string) {
	t.Helper()
	names, err := readOrganisationOperations(data, digest)
	if !errors.Is(err, ErrOrganisationOperationsUnavailable) || names != nil {
		t.Fatalf("%s: %v, %v", label, names, err)
	}
	if err.Error() == ErrOrganisationOperationsUnavailable.Error() {
		t.Fatalf("%s: the refusal does not say which guard refused", label)
	}
}

func TestOrganisationOperationsDigestRefusesAChangedNameSet(t *testing.T) {
	for label, data := range map[string][]byte{
		"extra name":   []byte(`{"operations":["admins.admit","admins.remove","agents.create","ids.revoke","members.admit","members.remove","people.invite","teams.create","teams.delete","teams.rotate","teams.visibility"],"v":1}` + "\n"),
		"deleted name": []byte(`{"operations":["admins.admit","admins.remove","agents.create","ids.revoke","members.admit","members.remove","teams.create","teams.delete","teams.visibility"],"v":1}` + "\n"),
	} {
		if _, err := readOrganisationOperations(data, sha256Hex(data)); err != nil {
			t.Fatalf("%s is well formed: %v", label, err)
		}
		requireCatalogueUnavailable(t, label, data, OrganisationOperationsSHA256)
	}
}

func TestOrganisationOperationsEachDecoderGuardRefusesOnItsOwn(t *testing.T) {
	for label, text := range map[string]string{
		"empty":            "",
		"only lf":          "\n",
		"no lf":            `{"operations":["teams.rotate"],"v":1}`,
		"two lf":           `{"operations":["teams.rotate"],"v":1}` + "\n\n",
		"not canonical":    `{"operations":["teams.rotate"], "v":1}` + "\n",
		"unsorted members": `{"v":1,"operations":["teams.rotate"]}` + "\n",
		"trailing data":    `{"operations":["teams.rotate"],"v":1}{}` + "\n",
		"duplicate member": `{"operations":["teams.rotate"],"v":1,"v":1}` + "\n",
		"edition 2":        `{"operations":["teams.rotate"],"v":2}` + "\n",
		"edition float":    `{"operations":["teams.rotate"],"v":1.0}` + "\n",
		"edition bool":     `{"operations":["teams.rotate"],"v":true}` + "\n",
		"no edition":       `{"operations":["teams.rotate"]}` + "\n",
		"no operations":    `{"v":1}` + "\n",
		"extra member":     `{"extra":0,"operations":["teams.rotate"],"v":1}` + "\n",
		"no names":         `{"operations":[],"v":1}` + "\n",
		"names not list":   `{"operations":"teams.rotate","v":1}` + "\n",
		"name not string":  `{"operations":[1],"v":1}` + "\n",
		"unsorted names":   `{"operations":["teams.rotate","teams.create"],"v":1}` + "\n",
		"duplicate name":   `{"operations":["teams.rotate","teams.rotate"],"v":1}` + "\n",
		"name without dot": `{"operations":["teams"],"v":1}` + "\n",
		"name uppercase":   `{"operations":["Teams.rotate"],"v":1}` + "\n",
		"not object":       "[]\n",
		"not utf8":         "\xff\n",
	} {
		data := []byte(text)
		requireCatalogueUnavailable(t, label, data, sha256Hex(data))
	}
}

func TestOrganisationOperationsReaderAcceptsAWellFormedNeighbour(t *testing.T) {
	data := []byte(`{"operations":["a.b","teams.rotate"],"v":1}` + "\n")
	names, err := readOrganisationOperations(data, sha256Hex(data))
	if err != nil || !slices.Equal(names, []string{"a.b", "teams.rotate"}) {
		t.Fatalf("%v, %v", names, err)
	}
}
