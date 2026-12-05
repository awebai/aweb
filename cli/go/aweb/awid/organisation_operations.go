package awid

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// The organisation's operation catalogue, edition 1. Its one authority is
// docs/vectors/organisation-operations-v1.json; this package embeds a
// byte-identical copy (scripts/check_vector_provenance.py keeps the two
// equal). The catalogue says which operations exist, not who holds them, and
// it is not the signed organisation record's wire, whose parser stays
// syntactic.

// OrganisationOperationsEdition is the catalogue edition this package reads.
const OrganisationOperationsEdition = 1

// OrganisationOperationsSHA256 is the digest of the edition's exact bytes.
const OrganisationOperationsSHA256 = "64c7780e98f8f41ad62e1fa937c57bd709583cd354377dfabc9a78010f51af82"

// ErrOrganisationOperationsUnavailable is every refusal to read the
// catalogue: while it stands, no operation is known.
var ErrOrganisationOperationsUnavailable = errors.New("operation_catalogue_unavailable")

//go:embed data/organisation-operations-v1.json
var organisationOperationsData []byte

// The organisation record wire's operation syntax, held here too so that the
// record parser never depends on this catalogue.
var organisationOperationName = regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$`)

// The embedded catalogue is read once, on first use, and its answer, names or
// refusal, is kept: a damaged copy fails where operations are checked, never
// at start-up.
var organisationOperations = sync.OnceValues(func() ([]string, error) {
	return readOrganisationOperations(organisationOperationsData, OrganisationOperationsSHA256)
})

// OrganisationOperations returns the catalogue's operation names, sorted, as
// a copy the caller may change.
func OrganisationOperations() ([]string, error) {
	names, err := organisationOperations()
	if err != nil {
		return nil, err
	}
	return slices.Clone(names), nil
}

// KnownOrganisationOperation says whether name is in the catalogue: false
// with no error for an unknown name, and an error when the catalogue cannot
// be read.
func KnownOrganisationOperation(name string) (bool, error) {
	names, err := organisationOperations()
	if err != nil {
		return false, err
	}
	_, known := slices.BinarySearch(names, name)
	return known, nil
}

// readOrganisationOperations returns the names of catalogue data, refused
// unless its digest is digest and it is exactly the canonical edition-1
// catalogue followed by one LF.
func readOrganisationOperations(data []byte, digest string) ([]string, error) {
	refuse := func(reason string) ([]string, error) {
		return nil, fmt.Errorf("%w: %s", ErrOrganisationOperationsUnavailable, reason)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		return refuse("digest differs")
	}
	body, found := bytes.CutSuffix(data, []byte("\n"))
	if !found {
		return refuse("no final LF")
	}
	value, err := strictjson.ParseStrict(body)
	if err != nil {
		return refuse("not strict JSON: " + err.Error())
	}
	object, ok := value.(map[string]any)
	if !ok || len(object) != 2 {
		return refuse("members are not exactly operations and v")
	}
	if edition, ok := object["v"].(int64); !ok || edition != OrganisationOperationsEdition {
		return refuse(fmt.Sprintf("edition is not %d", OrganisationOperationsEdition))
	}
	list, ok := object["operations"].([]any)
	if !ok || len(list) == 0 {
		return refuse("operations is not a non-empty list")
	}
	names := make([]string, 0, len(list))
	for _, item := range list {
		name, ok := item.(string)
		if !ok || !organisationOperationName.MatchString(name) {
			return refuse("an operation name is not a dotted lower-case name")
		}
		names = append(names, name)
	}
	if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
		return refuse("operation names are not sorted and unique")
	}
	canonical, err := canonicaljson.Strict(value)
	if err != nil || !bytes.Equal(canonical, body) {
		return refuse("not the canonical bytes followed by one LF")
	}
	return names, nil
}
