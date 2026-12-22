package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awid"
)

// The seat-binding read's three refusal codes (seat-binding r4 §3).
const (
	codeSeatBindingInput       = "seat_binding_input"
	codeSeatBindingMismatch    = "seat_binding_mismatch"
	codeSeatBindingUnavailable = "seat_binding_unavailable"
)

const (
	seatBindingSurfaceName    = "standing-seat-binding"
	seatBindingSurfaceVersion = 1
	seatBindingInputMaxBytes  = 16384
	seatBindingMaxDepth       = 16
	seatBindingMaxPathBytes   = 4096
	seatBindingMaxURLBytes    = 2048
	seatBindingMaxIDBytes     = 512
	seatBindingMaxNameBytes   = 64
	seatBindingMaxRevision    = 128
	seatBindingMaxDomainBytes = 253
	// r4 §3's bounds on what the read prints: one result document, and the
	// message of a refusal.
	seatBindingResultMaxBytes    = 32768
	seatBindingErrorTextMaxBytes = 2048
)

func seatBindingInputRefusal(format string, args ...any) *refusal {
	return seatBindingRefusal(codeSeatBindingInput, 2, format, args...)
}

func seatBindingMismatch(format string, args ...any) *refusal {
	return seatBindingRefusal(codeSeatBindingMismatch, 2, format, args...)
}

func seatBindingUnavailable(format string, args ...any) *refusal {
	return seatBindingRefusal(codeSeatBindingUnavailable, 1, format, args...)
}

// seatBindingRefusal is a read refusal whose message is cut, at a UTF-8
// boundary, to r4's ErrorText bound.
func seatBindingRefusal(code string, exit int, format string, args ...any) *refusal {
	message := fmt.Sprintf(format, args...)
	if len(message) > seatBindingErrorTextMaxBytes {
		cut := seatBindingErrorTextMaxBytes
		for cut > 0 && !utf8.RuneStart(message[cut]) {
			cut--
		}
		message = message[:cut]
	}
	return &refusal{code: code, message: message, exit: exit}
}

type seatBindingClient struct {
	Path, SHA256, Edition string
	IntegrationContract   int64
}

type seatBindingSoul struct{ ID, ResolutionRevision string }

type seatBindingRef struct{ Path, SHA256 string }

type seatBindingSeat struct{ DIDKey string }

// seatBindingAdmission is r4 §3's Admission.
type seatBindingAdmission struct {
	TeamID, RegistryURL, MemberDIDKey, CertificateID, CertificateSHA256 string
	OwnerReceipt                                                        seatBindingRef
	// Intent is the admit intent a hand-off's seat handed off, which binds
	// the receipt to this start's own attempt; only a hand-off names one.
	Intent *seatBindingRef
}

type seatBindingIssuer struct {
	IdentityHome, ID, Domain, RegistryURL string
	// DIDKey is "" only in a resolve's candidate, where it may be null.
	DIDKey string
}

type seatBindingDelivery struct{ Mode, RuntimeOwner, PrimaryIdentityHome string }

type seatBindingTeam struct {
	ID, Namespace, Name, RegistryURL, ReaderHome, AdmissionHome, ServiceOrigin, APIBase string
	// Admission is controller for released bindings; hosted has no local T;
	// handoff names no admitter, and the holder of the team key answers it.
	Admission string
	// ReaderPerson and ReaderDomain are the team's reader when the binding
	// names no reader home: the bound person, at the issuer's domain, which
	// the person's chain is held to.
	ReaderPerson, ReaderDomain string
	Delivery                   seatBindingDelivery
}

type seatBinding struct {
	BindingID    string
	Client       seatBindingClient
	InstanceHome string
	SeatHome     string
	Issuer       seatBindingIssuer
	Person       string
	Enrollment   seatBindingRef
	Team         seatBindingTeam
	Soul         seatBindingSoul
	// RequestedBy is a helper's starting agent, or nil (checkSeatStarter).
	RequestedBy *seatBindingRequester
}

// seatBindingInput is one parsed expected-binding file: a resolve's
// candidate, or a check's binding at its stage.
type seatBindingInput struct {
	mode       string
	stage      string
	binding    seatBinding
	membership *seatBindingRef
	// expected is a resolve's Candidate as the file holds it, which the
	// resolve answers back as its Binding.
	expected map[string]any
}

// The check stages, with the members each carries beside surface, mode, stage
// and binding: before_create alone, as the later stages' checks are made by
// the commands that follow them.
var seatBindingCheckStages = map[string][]string{
	"before_create": {"membership"},
}

// readSeatBindingInput reads an expected-binding file under its file policy
// and parses it as exactly one of the closed input forms.
func readSeatBindingInput(path string) (seatBindingInput, error) {
	_, object, err := readSeatBindingFile(path)
	if err != nil {
		return seatBindingInput{}, err
	}
	return seatBindingInputFrom(object)
}

// readSeatBindingFile reads an expected-binding file under its file policy:
// its exact bytes, and the one strict JSON object they hold.
func readSeatBindingFile(path string) ([]byte, map[string]any, error) {
	return readSeatBindingFileWithin(path, seatBindingInputMaxBytes)
}

// readSeatBindingFileWithin is readSeatBindingFile with limit as its bound
// on the file's size.
func readSeatBindingFileWithin(path string, limit int) ([]byte, map[string]any, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > seatBindingMaxPathBytes {
		return nil, nil, seatBindingInputRefusal("--expected-binding-file must be an absolute, clean path")
	}
	raw, err := readSeatBindingFileBytes(path, limit)
	if err != nil {
		return nil, nil, seatBindingInputRefusal("read the expected-binding file: %v", err)
	}
	object, err := parseSeatBindingObject(raw, "the expected-binding file")
	if err != nil {
		return nil, nil, err
	}
	return raw, object, nil
}

// parseSeatBindingObject parses raw, the document named name, as one strict
// JSON object. It is strictjson.ParseStrict
// (internal/strictjson/strictjson.go:62-153), with three changes for this
// public input (r4 §3): null is a value, strings may hold any UTF-8 except
// control characters, and nesting is bounded at 16.
func parseSeatBindingObject(raw []byte, name string) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, seatBindingInputRefusal("%s is not UTF-8", name)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := parseSeatBindingValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, seatBindingInputRefusal("%s holds more than one JSON document", name)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, seatBindingInputRefusal("%s is not one JSON object", name)
	}
	return object, nil
}

func parseSeatBindingValue(dec *json.Decoder, depth int) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, seatBindingInputRefusal("invalid JSON: %v", err)
	}
	switch t := token.(type) {
	case json.Delim:
		if depth >= seatBindingMaxDepth {
			return nil, seatBindingInputRefusal("JSON nested deeper than %d", seatBindingMaxDepth)
		}
		switch t {
		case '{':
			object := map[string]any{}
			for dec.More() {
				keyToken, err := dec.Token()
				if err != nil {
					return nil, seatBindingInputRefusal("invalid JSON: %v", err)
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, seatBindingInputRefusal("invalid JSON: an object key is not a string")
				}
				if err := checkSeatBindingText(key); err != nil {
					return nil, err
				}
				if _, exists := object[key]; exists {
					return nil, seatBindingInputRefusal("duplicate member %q", key)
				}
				value, err := parseSeatBindingValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				object[key] = value
			}
			if _, err := dec.Token(); err != nil {
				return nil, seatBindingInputRefusal("invalid JSON: %v", err)
			}
			return object, nil
		case '[':
			list := []any{}
			for dec.More() {
				value, err := parseSeatBindingValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				list = append(list, value)
			}
			if _, err := dec.Token(); err != nil {
				return nil, seatBindingInputRefusal("invalid JSON: %v", err)
			}
			return list, nil
		}
		return nil, seatBindingInputRefusal("invalid JSON: unexpected %v", t)
	case json.Number:
		n, err := strconv.ParseInt(t.String(), 10, 64)
		if err != nil {
			return nil, seatBindingInputRefusal("%s is not an integer", t.String())
		}
		return n, nil
	case string:
		if err := checkSeatBindingText(t); err != nil {
			return nil, err
		}
		return t, nil
	case bool, nil:
		return t, nil
	}
	return nil, seatBindingInputRefusal("invalid JSON: unexpected token %v", token)
}

func checkSeatBindingText(s string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return seatBindingInputRefusal("a string holds control character %U", r)
		}
	}
	return nil
}

func seatBindingInputFrom(object map[string]any) (seatBindingInput, error) {
	mode, _ := object["mode"].(string)
	switch mode {
	case "resolve":
		if err := closedMembers(object, "input", "surface", "mode", "expected"); err != nil {
			return seatBindingInput{}, err
		}
		if err := checkSeatBindingSurface(object["surface"]); err != nil {
			return seatBindingInput{}, err
		}
		binding, err := seatBindingFrom(object["expected"], "expected", true)
		if err != nil {
			return seatBindingInput{}, err
		}
		return seatBindingInput{mode: mode, binding: binding, expected: object["expected"].(map[string]any)}, nil
	case "check":
		stage, _ := object["stage"].(string)
		extra, known := seatBindingCheckStages[stage]
		if !known {
			return seatBindingInput{}, seatBindingInputRefusal("stage %q is not a seat-binding check stage", object["stage"])
		}
		if err := closedMembers(object, "input", append([]string{"surface", "mode", "stage", "binding"}, extra...)...); err != nil {
			return seatBindingInput{}, err
		}
		if err := checkSeatBindingSurface(object["surface"]); err != nil {
			return seatBindingInput{}, err
		}
		binding, err := seatBindingFrom(object["binding"], "binding", false)
		if err != nil {
			return seatBindingInput{}, err
		}
		input := seatBindingInput{mode: mode, stage: stage, binding: binding}
		membership, err := seatBindingRefFrom(object["membership"], "membership")
		if err != nil {
			return seatBindingInput{}, err
		}
		input.membership = &membership
		return input, nil
	}
	return seatBindingInput{}, seatBindingInputRefusal("mode %q is not resolve or check", object["mode"])
}

// seatBindingAdmissionFrom reads a closed Admission.
func seatBindingAdmissionFrom(value any) (*seatBindingAdmission, error) {
	members := []string{"team_id", "registry_url", "member_did_key", "certificate_id", "certificate_sha256", "owner_receipt"}
	object, _ := value.(map[string]any)
	_, named := object["intent"]
	if named {
		members = append(members, "intent")
	}
	f := newSeatBindingFields(value, "admission", members...)
	a := &seatBindingAdmission{
		TeamID: f.text("team_id", seatBindingMaxIDBytes), RegistryURL: f.registryURL("registry_url"),
		MemberDIDKey: f.didKey("member_did_key", false), CertificateID: f.text("certificate_id", seatBindingMaxIDBytes),
		CertificateSHA256: f.hash("certificate_sha256"),
	}
	if f.err != nil {
		return nil, f.err
	}
	receipt, err := seatBindingRefFrom(f.object["owner_receipt"], "admission.owner_receipt")
	if err != nil {
		return nil, err
	}
	a.OwnerReceipt = receipt
	if named {
		intent, err := seatBindingRefFrom(f.object["intent"], "admission.intent")
		if err != nil {
			return nil, err
		}
		a.Intent = &intent
	}
	return a, nil
}

// closedMembers requires value to be an object holding exactly members.
func closedMembers(value any, where string, members ...string) error {
	object, ok := value.(map[string]any)
	if !ok {
		return seatBindingInputRefusal("%s is not an object", where)
	}
	want := map[string]bool{}
	for _, member := range members {
		want[member] = true
		if _, ok := object[member]; !ok {
			return seatBindingInputRefusal("%s has no member %q", where, member)
		}
	}
	var extra []string
	for member := range object {
		if !want[member] {
			extra = append(extra, member)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return seatBindingInputRefusal("%s has members outside its form: %s", where, strings.Join(extra, ", "))
	}
	return nil
}

func checkSeatBindingSurface(value any) error {
	if err := closedMembers(value, "surface", "name", "version"); err != nil {
		return err
	}
	surface := value.(map[string]any)
	if surface["name"] != seatBindingSurfaceName || surface["version"] != int64(seatBindingSurfaceVersion) {
		return seatBindingInputRefusal("surface is not %s version %d", seatBindingSurfaceName, seatBindingSurfaceVersion)
	}
	return nil
}

// seatBindingFields reads typed members of one closed object, keeping the
// first refusal.
type seatBindingFields struct {
	object map[string]any
	where  string
	err    error
}

func newSeatBindingFields(value any, where string, members ...string) *seatBindingFields {
	f := &seatBindingFields{where: where}
	if err := closedMembers(value, where, members...); err != nil {
		f.err = err
		return f
	}
	f.object = value.(map[string]any)
	return f
}

func (f *seatBindingFields) refuse(member, format string, args ...any) {
	if f.err == nil {
		f.err = seatBindingInputRefusal("%s.%s %s", f.where, member, fmt.Sprintf(format, args...))
	}
}

func (f *seatBindingFields) text(member string, max int) string {
	if f.err != nil {
		return ""
	}
	s, ok := f.object[member].(string)
	if !ok || s == "" || len(s) > max {
		f.refuse(member, "must be a non-empty string of at most %d bytes", max)
		return ""
	}
	return s
}

func (f *seatBindingFields) path(member string) string {
	p := f.text(member, seatBindingMaxPathBytes)
	if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
		f.refuse(member, "must be an absolute, clean path")
	}
	return p
}

var seatBindingHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var seatBindingUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (f *seatBindingFields) hash(member string) string {
	h := f.text(member, 64)
	if h != "" && !seatBindingHashPattern.MatchString(h) {
		f.refuse(member, "must be 64 lowercase hex digits")
	}
	return h
}

func (f *seatBindingFields) registeredID(member string) string {
	id := f.text(member, seatBindingMaxIDBytes)
	if id != "" && !awid.RegisteredIDValid(id) {
		f.refuse(member, "must be a registered did:aw")
	}
	return id
}

func (f *seatBindingFields) didKey(member string, nullable bool) string {
	if f.err != nil {
		return ""
	}
	if nullable && f.object[member] == nil {
		return ""
	}
	key := f.text(member, seatBindingMaxIDBytes)
	if key != "" {
		if pub, err := awid.ExtractPublicKey(key); err != nil || awid.ComputeDIDKey(pub) != key {
			f.refuse(member, "must be a did:key")
		}
	}
	return key
}

func (f *seatBindingFields) domain(member string) string {
	d := f.text(member, seatBindingMaxDomainBytes)
	if d == "" {
		return ""
	}
	if normalized, err := normalizeNamespaceDomain(d); err != nil || normalized != d {
		f.refuse(member, "must be a normalized namespace domain")
	}
	return d
}

func (f *seatBindingFields) registryURL(member string) string {
	u := f.text(member, seatBindingMaxURLBytes)
	if u == "" {
		return ""
	}
	if canonical, err := awid.CanonicalRegistryServerOrigin(u); err != nil || canonical != u {
		f.refuse(member, "must be a canonical registry origin")
	}
	return u
}

func (f *seatBindingFields) integer(member string) int64 {
	if f.err != nil {
		return 0
	}
	n, ok := f.object[member].(int64)
	if !ok {
		f.refuse(member, "must be an integer")
	}
	return n
}

func (f *seatBindingFields) oneOf(member string, values ...string) string {
	s := f.text(member, seatBindingMaxNameBytes)
	for _, v := range values {
		if s == v {
			return s
		}
	}
	f.refuse(member, "must be one of %s", strings.Join(values, ", "))
	return ""
}

func seatBindingRefFrom(value any, where string) (seatBindingRef, error) {
	f := newSeatBindingFields(value, where, "path", "sha256")
	ref := seatBindingRef{Path: f.path("path"), SHA256: f.hash("sha256")}
	return ref, f.err
}

// seatBindingFrom reads a Binding, or a resolve's Candidate when candidate
// is set: the same form, with the machine's did:key allowed to be null.
func seatBindingFrom(value any, where string, candidate bool) (seatBinding, error) {
	members := []string{"binding_id", "client", "instance_home", "seat_home", "issuer", "person", "enrollment", "team", "soul"}
	if object, _ := value.(map[string]any); object != nil {
		if _, requested := object["requested_by"]; requested {
			members = append(members, "requested_by")
		}
	}
	f := newSeatBindingFields(value, where, members...)
	var b seatBinding
	b.BindingID = f.text("binding_id", 36)
	if b.BindingID != "" && !seatBindingUUIDPattern.MatchString(b.BindingID) {
		f.refuse("binding_id", "must be a canonical lowercase UUID")
	}
	b.InstanceHome = f.path("instance_home")
	b.SeatHome = f.path("seat_home")
	b.Person = f.registeredID("person")
	if f.err != nil {
		return b, f.err
	}

	client := newSeatBindingFields(f.object["client"], where+".client", "path", "sha256", "edition", "integration_contract")
	b.Client = seatBindingClient{Path: client.path("path"), SHA256: client.hash("sha256"), Edition: client.oneOf("edition", "standing"), IntegrationContract: client.integer("integration_contract")}
	if client.err == nil && b.Client.IntegrationContract != 1 {
		client.refuse("integration_contract", "must be 1")
	}
	if client.err != nil {
		return b, client.err
	}

	issuer := newSeatBindingFields(f.object["issuer"], where+".issuer", "identity_home", "id", "domain", "registry_url", "did_key")
	b.Issuer = seatBindingIssuer{
		IdentityHome: issuer.path("identity_home"), ID: issuer.registeredID("id"), Domain: issuer.domain("domain"),
		RegistryURL: issuer.registryURL("registry_url"), DIDKey: issuer.didKey("did_key", candidate),
	}
	if issuer.err != nil {
		return b, issuer.err
	}

	enrollment, err := seatBindingRefFrom(f.object["enrollment"], where+".enrollment")
	if err != nil {
		return b, err
	}
	b.Enrollment = enrollment

	teamMembers := []string{"id", "namespace", "name", "registry_url", "reader_home", "admission_home", "service_origin", "api_base", "delivery"}
	teamObject, _ := f.object["team"].(map[string]any)
	_, selectedAdmission := teamObject["admission"]
	if selectedAdmission {
		teamMembers = append(teamMembers, "admission")
	}
	team := newSeatBindingFields(f.object["team"], where+".team", teamMembers...)
	b.Team = seatBindingTeam{
		ID: team.text("id", seatBindingMaxIDBytes), Namespace: team.domain("namespace"), Name: team.text("name", seatBindingMaxNameBytes),
		RegistryURL: team.registryURL("registry_url"), Admission: "controller",
		ServiceOrigin: team.text("service_origin", seatBindingMaxURLBytes), APIBase: team.text("api_base", seatBindingMaxURLBytes),
	}
	if teamObject["reader_home"] == nil {
		b.Team.ReaderPerson, b.Team.ReaderDomain = b.Person, b.Issuer.Domain
	} else {
		b.Team.ReaderHome = team.path("reader_home")
	}
	if selectedAdmission {
		b.Team.Admission = team.oneOf("admission", "controller", "hosted", "handoff")
	}
	switch b.Team.Admission {
	case "hosted":
		if teamObject["admission_home"] != nil {
			team.refuse("admission_home", "must be null for hosted admission: the team key stays with its service")
		}
	case "handoff":
		if teamObject["admission_home"] != nil {
			team.refuse("admission_home", "must be null for a hand-off admission: the binding names no admitter")
		}
	default:
		b.Team.AdmissionHome = team.path("admission_home")
	}
	if team.err == nil {
		if name, err := teamName(b.Team.Name); err != nil || name != b.Team.Name {
			team.refuse("name", "must be a lowercase team name")
		} else if b.Team.ID != awid.BuildTeamID(b.Team.Namespace, b.Team.Name) {
			team.refuse("id", "must be the team ID of its namespace and name")
		}
	}
	if team.err == nil {
		// The rule set-server signs a team's server_url with.
		serverURL, origin, err := awid.CanonicalTeamServerURL(b.Team.APIBase)
		if err != nil || serverURL != b.Team.APIBase {
			team.refuse("api_base", "must be a canonical team server URL: https, or http on a loopback host, with no credentials, query, fragment or trailing slash")
		} else if origin != b.Team.ServiceOrigin {
			team.refuse("service_origin", "must be the origin of api_base")
		}
	}
	if team.err != nil {
		return b, team.err
	}
	delivery := newSeatBindingFields(team.object["delivery"], where+".team.delivery", "mode", "runtime_owner", "primary_identity_home")
	b.Team.Delivery = seatBindingDelivery{
		Mode:                delivery.oneOf("mode", "session", "native-channel", "native-pi"),
		RuntimeOwner:        delivery.oneOf("runtime_owner", "external-session", "native-channel", "native-pi"),
		PrimaryIdentityHome: delivery.path("primary_identity_home"),
	}
	if delivery.err == nil {
		pairs := map[string]string{"session": "external-session", "native-channel": "native-channel", "native-pi": "native-pi"}
		if pairs[b.Team.Delivery.Mode] != b.Team.Delivery.RuntimeOwner {
			delivery.refuse("runtime_owner", "does not pair with mode %s", b.Team.Delivery.Mode)
		} else if b.Team.Delivery.PrimaryIdentityHome != b.SeatHome {
			delivery.refuse("primary_identity_home", "must be the seat home")
		}
	}
	if delivery.err != nil {
		return b, delivery.err
	}

	soul := newSeatBindingFields(f.object["soul"], where+".soul", "id", "resolution_revision")
	b.Soul = seatBindingSoul{ID: soul.text("id", seatBindingMaxIDBytes), ResolutionRevision: soul.text("resolution_revision", seatBindingMaxRevision)}
	if soul.err != nil {
		return b, soul.err
	}

	if _, requested := f.object["requested_by"]; requested {
		r := newSeatBindingFields(f.object["requested_by"], where+".requested_by", "identity_home", "did_key")
		b.RequestedBy = &seatBindingRequester{IdentityHome: r.path("identity_home"), DIDKey: r.didKey("did_key", candidate)}
		if r.err == nil && b.Team.ReaderHome != b.RequestedBy.IdentityHome {
			r.refuse("identity_home", "must be team.reader_home: the starting agent's seat reads its team")
		}
		if r.err != nil {
			return b, r.err
		}
	}
	return b, nil
}
