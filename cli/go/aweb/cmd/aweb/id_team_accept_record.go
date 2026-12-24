package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const hostedAcceptRecordLimit = 1024 * 1024

// The new private writer emits every member, including empty result fields.
// Check these exact names before encoding/json's folded struct-field matching.
const hostedAcceptRecordMembers = "version binding_id attempt_key intent_sha256 team_id team_did_key registry_url api_base member_did_key alias creator_id subject_issuer_domain invitation_file invite_id admission_id certificate_id certificate certificate_sha256 state request request_sha256 token_sha256 preparation_request_sha256 preparation_response_sha256"

// hostedAcceptRequestMembers are the members of the request kept in the
// record, and hostedAcceptStatementMembers what a machine seat's request
// carries besides: its machine's statement and that statement's signature
// (agentinvitation.BuildMachineSeatAccept).
//
// The record and the request in it stay as they are. The clients already
// installed refuse a member they do not know, and an agent keeps the client
// it started with, so an older one works on the seats this one made. What
// they do not know is kept in files of its own beside the record, under names
// they skip there: the request as it was sent, when it carried a statement
// (hostedAcceptStatedFile), and the code of a refusal with only a code
// (hostedAcceptRefusalFile).
const (
	hostedAcceptRequestMembers   = "token subject_id subject_did_key subject_id_chain identity_scope alias"
	hostedAcceptStatementMembers = "machine_statement machine_signature"
)

// A hosted record is H's original request and observed result, never a team
// signing authority. Controller records in admissions/*.json keep their owner.
// All secret-bearing storage is reached through an explicit closure accessor;
// ordinary formatting/JSON cannot traverse its request or fingerprints.
type hostedAcceptRecord struct {
	meta    hostedAcceptMeta
	private func() hostedAcceptPrivate
	// unreleased says the record was read in the form of
	// hostedAcceptUnreleased, which the next write replaces.
	unreleased bool
}

type hostedAcceptMeta struct {
	Version           int    `json:"version"`
	BindingID         string `json:"binding_id"`
	AttemptKey        string `json:"attempt_key"`
	IntentSHA256      string `json:"intent_sha256"`
	TeamID            string `json:"team_id"`
	TeamDIDKey        string `json:"team_did_key"`
	RegistryURL       string `json:"registry_url"`
	APIBase           string `json:"api_base"`
	MemberDIDKey      string `json:"member_did_key"`
	Alias             string `json:"alias"`
	CreatorID         string `json:"creator_id"`
	SubjectDomain     string `json:"subject_issuer_domain"`
	InvitationFile    string `json:"invitation_file"`
	InviteID          string `json:"invite_id"`
	AdmissionID       string `json:"admission_id"`
	CertificateID     string `json:"certificate_id"`
	Certificate       string `json:"certificate"`
	CertificateSHA256 string `json:"certificate_sha256"`
	State             string `json:"state"`
	// RefusalCode is the service's code, when a refusal with only a code
	// answered the first send of this request: State is then refused, with
	// no admission the service named. On disk the record stays prepared, as
	// it was when the request was sent, and the code is beside it.
	RefusalCode string `json:"-"`
}

// hostedAcceptRefusalCode is the shape of a refusal's code as this machine
// keeps it, beside the accept's record and beside a handed act: the codes of a
// service's closed admission answers, which hold no digit. It is narrower
// than serviceCodePattern.
var hostedAcceptRefusalCode = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

type hostedAcceptPrivate struct {
	Request []byte `json:"request"`
	// Stated is the request as it is sent, when it carries its machine's
	// statement: Request with the statement's members.
	Stated                    []byte `json:"-"`
	RequestSHA256             string `json:"request_sha256"`
	TokenSHA256               string `json:"token_sha256"`
	PreparationRequestSHA256  string `json:"preparation_request_sha256"`
	PreparationResponseSHA256 string `json:"preparation_response_sha256"`
}

type hostedAcceptDisk struct {
	hostedAcceptMeta
	hostedAcceptPrivate
}

// body is the request as it is sent, and sent again.
func (p hostedAcceptPrivate) body() []byte {
	if p.Stated != nil {
		return p.Stated
	}
	return p.Request
}

// withoutStatement is a stated request's own request: the same members and
// values, without the statement's.
func withoutStatement(stated []byte) ([]byte, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(stated, &members); err != nil {
		return nil, err
	}
	for _, member := range strings.Fields(hostedAcceptStatementMembers) {
		delete(members, member)
	}
	return json.Marshal(members)
}

// hostedAcceptUnreleased is the record as builds between 0.1.8 and 0.1.9
// wrote it, which no released client reads: a refusal's code in it, and a
// request with its machine's statement. It is read, and rewritten in the
// record's own form by the next accept or step that checks the seat's
// admission. This, isHostedAcceptUnreleased, readHostedAcceptUnreleased and
// settledHostedAcceptRecord go once the seats such a build made are retired.
type hostedAcceptUnreleased struct {
	hostedAcceptDisk
	RefusalCode string `json:"refusal_code"`
}

func hostedAcceptDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func newHostedAcceptRecord(meta hostedAcceptMeta, private hostedAcceptPrivate) *hostedAcceptRecord {
	request, stated := bytes.Clone(private.Request), bytes.Clone(private.Stated)
	private.Request, private.Stated = nil, nil
	return &hostedAcceptRecord{meta: meta, private: func() hostedAcceptPrivate {
		copy := private
		copy.Request, copy.Stated = bytes.Clone(request), bytes.Clone(stated)
		return copy
	}}
}

func hostedAcceptFile(root, bindingID string) awconfig.RecoveryFile {
	return hostedAcceptFileNamed(root, bindingID+".json")
}

func hostedAcceptStatedFile(root, bindingID string) awconfig.RecoveryFile {
	return hostedAcceptFileNamed(root, bindingID+".request")
}

func hostedAcceptRefusalFile(root, bindingID string) awconfig.RecoveryFile {
	return hostedAcceptFileNamed(root, bindingID+".refused")
}

func hostedAcceptFileNamed(root, name string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: root}, Name: filepath.Join(standinghome.AdmissionsDir, "hosted", name)}
}

func (r *hostedAcceptRecord) check(bindingID string) error {
	m := r.meta
	if m.Version != 1 || m.BindingID != bindingID || !seatBindingUUIDPattern.MatchString(m.BindingID) || !seatBindingUUIDPattern.MatchString(m.AttemptKey) || !seatBindingHashPattern.MatchString(m.IntentSHA256) || r.private == nil {
		return errors.New("record coordinates")
	}
	if m.State != "prepared" && m.State != "confirmed" && m.State != "refused" {
		return errors.New("record state")
	}
	if m.TeamID == "" || m.RegistryURL == "" || m.APIBase == "" || m.MemberDIDKey == "" || m.Alias == "" || m.CreatorID == "" || m.SubjectDomain == "" || !filepath.IsAbs(m.InvitationFile) || m.InviteID == "" {
		return errors.New("original selection")
	}
	teamPublicKey, err := awid.ExtractPublicKey(m.TeamDIDKey)
	if err != nil || awid.ComputeDIDKey(teamPublicKey) != m.TeamDIDKey {
		return errors.New("original independent team authority")
	}
	if !seatBindingUUIDPattern.MatchString(m.InviteID) || (m.AdmissionID != "" && !seatBindingUUIDPattern.MatchString(m.AdmissionID)) || (m.CertificateID != "" && !seatBindingUUIDPattern.MatchString(m.CertificateID)) || (m.CertificateID != "" && m.AdmissionID == "") {
		return errors.New("original result coordinates")
	}
	if m.State == "refused" && m.AdmissionID == "" && m.RefusalCode == "" {
		return errors.New("refused original slot")
	}
	if m.RefusalCode != "" && (m.State != "refused" || m.AdmissionID != "" || !hostedAcceptRefusalCode.MatchString(m.RefusalCode)) {
		return errors.New("refused original request")
	}
	if (m.Certificate == "") != (m.CertificateSHA256 == "") || (m.Certificate != "" && (m.AdmissionID == "" || m.CertificateID == "")) {
		return errors.New("original result artifact")
	}
	if registry, err := awid.CanonicalRegistryServerOrigin(m.RegistryURL); err != nil || registry != m.RegistryURL {
		return errors.New("original registry")
	}
	if base, _, err := awid.CanonicalTeamServerURL(m.APIBase); err != nil || base != m.APIBase {
		return errors.New("original service")
	}
	if domain, err := normalizeNamespaceDomain(m.SubjectDomain); err != nil || domain != m.SubjectDomain {
		return errors.New("original subject domain")
	}
	if _, _, err := awid.ParseTeamID(m.TeamID); err != nil || filepath.Clean(m.InvitationFile) != m.InvitationFile || len(m.InvitationFile) > seatBindingMaxPathBytes || len(m.Alias) > seatBindingMaxNameBytes || strings.TrimSpace(m.Alias) != m.Alias {
		return errors.New("original operands")
	}
	p := r.private()
	if len(p.Request) == 0 || hostedAcceptDigest(p.Request) != p.RequestSHA256 || !seatBindingHashPattern.MatchString(p.TokenSHA256) || !seatBindingHashPattern.MatchString(p.PreparationRequestSHA256) || !seatBindingHashPattern.MatchString(p.PreparationResponseSHA256) {
		return errors.New("original request")
	}
	body, err := parseSeatBindingObject(p.Request, "retained hosted request")
	if err != nil {
		return errors.New("original request shape")
	}
	if err := closedMembers(body, "retained hosted request", strings.Fields(hostedAcceptRequestMembers)...); err != nil {
		return errors.New("original request shape")
	}
	if p.Stated != nil {
		if err := checkHostedAcceptStated(p); err != nil {
			return err
		}
	}
	if body["subject_id"] != m.MemberDIDKey || body["subject_did_key"] != m.MemberDIDKey || body["identity_scope"] != awid.IdentityModeLocal || body["alias"] != m.Alias {
		return errors.New("original subject")
	}
	encoded, ok := body["token"].(string)
	if !ok || hostedAcceptDigest([]byte(encoded)) != p.TokenSHA256 {
		return errors.New("original invitation")
	}
	token, err := awid.ParseHostedInvitationToken(encoded)
	if err != nil || !token.MatchesService(m.APIBase) {
		return errors.New("original invitation service")
	}
	chain, err := hostedAcceptRequestChain(p.Request)
	if err != nil || chain.Leaf().ID() != m.MemberDIDKey || chain.Leaf().Domain() != m.SubjectDomain || chain.Leaf().Parent().ID() != m.CreatorID {
		return errors.New("original issuing context")
	}
	if m.State == "confirmed" {
		if m.AdmissionID == "" || m.CertificateID == "" || m.Certificate == "" || !seatBindingHashPattern.MatchString(m.CertificateSHA256) {
			return errors.New("confirmed result")
		}
	}
	if m.Certificate != "" {
		record := admissionRecord{TeamID: m.TeamID, RegistryURL: m.RegistryURL, MemberDIDKey: m.MemberDIDKey, Alias: m.Alias, CertificateID: m.CertificateID, Certificate: m.Certificate, CertificateSHA256: m.CertificateSHA256}
		cert, err := record.certificate()
		if err != nil || cert.Team != m.TeamID || cert.TeamDIDKey != m.TeamDIDKey || cert.MemberDIDKey != m.MemberDIDKey || cert.CertificateID != m.CertificateID || cert.Alias != m.Alias || cert.IdentityScope != awid.IdentityModeLocal || cert.MemberDIDAW != "" || cert.MemberAddress != "" {
			return errors.New("original certificate")
		}
	}
	return nil
}

// checkHostedAcceptStated holds when p's stated request is its request with a
// machine's statement, and nothing else.
func checkHostedAcceptStated(p hostedAcceptPrivate) error {
	stated, err := parseSeatBindingObject(p.Stated, "retained stated request")
	if err != nil {
		return errors.New("original stated request shape")
	}
	if err := closedMembers(stated, "retained stated request", strings.Fields(hostedAcceptRequestMembers+" "+hostedAcceptStatementMembers)...); err != nil {
		return errors.New("original stated request shape")
	}
	statement, _ := stated["machine_statement"].(string)
	if signature, _ := stated["machine_signature"].(string); statement == "" || len(signature) != 86 {
		return errors.New("original machine statement")
	}
	if request, err := withoutStatement(p.Stated); err != nil || !bytes.Equal(request, p.Request) {
		return errors.New("original stated request")
	}
	return nil
}

// The binding parser checks duplicate members but represents integers as
// int64. The released signed-chain codec requires its JSON number profile;
// decode that chain without changing either public parser's defaults.
func hostedAcceptRequestChain(raw []byte) (awid.IDChain, error) {
	var body struct {
		Chain map[string]any `json:"subject_id_chain"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&body); err != nil {
		return awid.IDChain{}, err
	}
	return awid.IDChainFromBundle(body.Chain)
}

func readHostedAcceptRecord(root, bindingID string) (*hostedAcceptRecord, error) {
	records, err := readHostedAcceptIndex(root, bindingID)
	return records[bindingID], err
}

func readHostedAcceptIndex(root, bindingID string) (map[string]*hostedAcceptRecord, error) {
	if !seatBindingUUIDPattern.MatchString(bindingID) {
		return nil, seatBindingInputRefusal("the hosted admission requires the binding's canonical UUID")
	}
	path, err := hostedAcceptFile(root, bindingID).Path()
	if err != nil {
		return nil, seatBindingMismatch("the hosted admission index path cannot be read; keep its original attempt")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, seatBindingUnavailable("the hosted admission index cannot be read")
	}
	records := map[string]*hostedAcceptRecord{}
	subjects := map[string]bool{}
	for _, entry := range entries {
		id, jsonFile := strings.CutSuffix(entry.Name(), ".json")
		if !jsonFile {
			continue
		}
		if !seatBindingUUIDPattern.MatchString(id) {
			return nil, seatBindingMismatch("the hosted admission index contains an ambiguous record name; it is kept unchanged")
		}
		record, err := readHostedAcceptRecordFile(root, id)
		if err != nil {
			return nil, err
		}
		if record == nil {
			return nil, seatBindingUnavailable("a hosted admission record disappeared during the complete index read")
		}
		key := record.meta.TeamID + "\x00" + record.meta.MemberDIDKey
		if subjects[key] {
			return nil, seatBindingMismatch("the hosted admission index contains competing original admissions")
		}
		subjects[key] = true
		records[id] = record
	}
	return records, nil
}

func readHostedAcceptRecordFile(root, bindingID string) (*hostedAcceptRecord, error) {
	if !seatBindingUUIDPattern.MatchString(bindingID) {
		return nil, seatBindingInputRefusal("the hosted admission requires the binding's canonical UUID")
	}
	file := hostedAcceptFile(root, bindingID)
	path, err := file.Path()
	if err != nil {
		return nil, seatBindingMismatch("the hosted admission record path cannot be read; keep its original attempt")
	}
	raw, err := readSeatBindingPrivateFileBytes(path, hostedAcceptRecordLimit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, seatBindingUnavailable("the hosted admission record cannot be read; keep its original attempt")
	}
	object, err := parseSeatBindingObject(raw, "the hosted admission record")
	if err != nil {
		return nil, seatBindingMismatch("the hosted admission record is malformed; it is kept unchanged")
	}
	var r *hostedAcceptRecord
	if isHostedAcceptUnreleased(object) {
		if r, err = readHostedAcceptUnreleased(raw, object); err != nil {
			return nil, seatBindingMismatch("the hosted admission record is malformed; it is kept unchanged")
		}
	} else {
		if err := closedMembers(object, "the hosted admission record", strings.Fields(hostedAcceptRecordMembers)...); err != nil {
			return nil, seatBindingMismatch("the hosted admission record has noncanonical members; keep its original bytes and check the retained attempt")
		}
		var disk hostedAcceptDisk
		if decodeOne(raw, &disk) != nil {
			return nil, seatBindingMismatch("the hosted admission record is malformed; it is kept unchanged")
		}
		if err := readBesideHostedAccept(root, bindingID, &disk); err != nil {
			return nil, seatBindingUnavailable("what is kept beside the hosted admission record cannot be read; keep its original attempt")
		}
		r = newHostedAcceptRecord(disk.hostedAcceptMeta, disk.hostedAcceptPrivate)
	}
	if r.check(bindingID) != nil {
		return nil, seatBindingMismatch("the hosted admission record does not hold together; it is kept unchanged")
	}
	return r, nil
}

func decodeOne(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("more than one JSON document")
	}
	return nil
}

// readBesideHostedAccept adds to the record in disk what is kept beside it.
// The refusal's code is of a record that has no answer: an older client may
// have sent the request again since and kept what it was told, and that is
// what the service last said.
func readBesideHostedAccept(root, bindingID string, disk *hostedAcceptDisk) error {
	path, err := hostedAcceptStatedFile(root, bindingID).Path()
	if err != nil {
		return err
	}
	if disk.Stated, err = readSeatBindingPrivateFileBytes(path, hostedAcceptRecordLimit); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if disk.State != "prepared" || disk.AdmissionID != "" {
		return nil
	}
	if path, err = hostedAcceptRefusalFile(root, bindingID).Path(); err != nil {
		return err
	}
	code, err := readRefusalCode(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	disk.State, disk.RefusalCode = "refused", code
	return err
}

// readRefusalCode is the code in a refusal's file: exactly one code and a
// newline, read as this user's own private file, never through a link and
// never from anything but a regular file.
func readRefusalCode(path string) (string, error) {
	data, err := readSeatBindingPrivateFileBytes(path, 128)
	if err != nil {
		return "", err
	}
	code, ended := strings.CutSuffix(string(data), "\n")
	if !ended || !hostedAcceptRefusalCode.MatchString(code) {
		return "", errors.New("it does not hold one refusal code")
	}
	return code, nil
}

// isHostedAcceptUnreleased reports whether object, a record, is in the form
// of hostedAcceptUnreleased.
func isHostedAcceptUnreleased(object map[string]any) bool {
	if _, refused := object["refusal_code"]; refused {
		return true
	}
	encoded, _ := object["request"].(string)
	request, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	var members map[string]json.RawMessage
	_ = json.Unmarshal(request, &members)
	_, stated := members["machine_statement"]
	return stated
}

func readHostedAcceptUnreleased(raw []byte, object map[string]any) (*hostedAcceptRecord, error) {
	members := strings.Fields(hostedAcceptRecordMembers)
	if _, refused := object["refusal_code"]; refused {
		members = append(members, "refusal_code")
	}
	if err := closedMembers(object, "the hosted admission record", members...); err != nil {
		return nil, err
	}
	var disk hostedAcceptUnreleased
	if err := decodeOne(raw, &disk); err != nil {
		return nil, err
	}
	meta, private := disk.hostedAcceptMeta, disk.hostedAcceptPrivate
	meta.RefusalCode = disk.RefusalCode
	if hostedAcceptDigest(private.Request) != private.RequestSHA256 {
		return nil, errors.New("original request")
	}
	request, err := withoutStatement(private.Request)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(request, private.Request) {
		private.Stated, private.Request, private.RequestSHA256 = private.Request, request, hostedAcceptDigest(request)
	}
	r := newHostedAcceptRecord(meta, private)
	r.unreleased = true
	return r, nil
}

// settledHostedAcceptRecord is readHostedAcceptRecord, once a record in the
// form of hostedAcceptUnreleased is rewritten in the record's own. While
// another holds the home's lock the record is only read: the next reads it
// again.
func settledHostedAcceptRecord(home standinghome.Home, bindingID string) (*hostedAcceptRecord, error) {
	r, err := readHostedAcceptRecord(home.Root, bindingID)
	if err != nil || r == nil || !r.unreleased {
		return r, err
	}
	err = withHomeLock(home, func() error {
		if r, err = readHostedAcceptRecord(home.Root, bindingID); err != nil || r == nil {
			return err
		}
		return writeHostedAcceptRecord(home.Root, r)
	})
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return r, nil
	}
	return r, err
}

func writeHostedAcceptRecord(root string, r *hostedAcceptRecord) error {
	if err := r.check(r.meta.BindingID); err != nil {
		return seatBindingMismatch("the hosted admission record cannot be retained; keep the original attempt")
	}
	// Production callers hold H's marker lock across this full-index decision
	// and the durable write. A new binding cannot replace a used original slot.
	records, err := readHostedAcceptIndex(root, r.meta.BindingID)
	if err != nil {
		return err
	}
	for id, original := range records {
		if id != r.meta.BindingID && original.meta.TeamID == r.meta.TeamID && original.meta.MemberDIDKey == r.meta.MemberDIDKey {
			return seatBindingMismatch("the seat already keeps an original hosted admission to this team; continue that binding and attempt")
		}
		if id == r.meta.BindingID && !sameHostedAcceptOriginal(original, r) {
			return seatBindingMismatch("the original hosted request cannot be replaced; continue its binding and attempt")
		}
	}
	meta, private := r.meta, r.private()
	// What is beside the record is written before it: the record is what
	// says there is an attempt.
	unretained := func() error {
		return seatBindingUnavailable("the original hosted admission cannot be retained; do not send another request")
	}
	if private.Stated != nil {
		if err := hostedAcceptStatedFile(root, meta.BindingID).Write(private.Stated); err != nil {
			return unretained()
		}
	}
	if meta.RefusalCode != "" {
		if err := hostedAcceptRefusalFile(root, meta.BindingID).Write([]byte(meta.RefusalCode + "\n")); err != nil {
			return unretained()
		}
		meta.State = "prepared"
	}
	raw, err := json.Marshal(hostedAcceptDisk{meta, private})
	if err != nil {
		return seatBindingUnavailable("the original hosted admission cannot be encoded")
	}
	if err := hostedAcceptFile(root, r.meta.BindingID).Write(append(raw, '\n')); err != nil {
		return unretained()
	}
	return nil
}
