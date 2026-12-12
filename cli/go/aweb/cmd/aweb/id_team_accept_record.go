package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const hostedAcceptRecordLimit = 1024 * 1024

// The new private writer emits every member, including empty result fields.
// Check these exact names before encoding/json's folded struct-field matching.
const hostedAcceptRecordMembers = "version binding_id attempt_key intent_sha256 team_id team_did_key registry_url api_base member_did_key alias creator_id subject_issuer_domain invitation_file invite_id admission_id certificate_id certificate certificate_sha256 state request request_sha256 token_sha256 preparation_request_sha256 preparation_response_sha256"

// A hosted record is H's original request and observed result, never a team
// signing authority. Controller records in admissions/*.json keep their owner.
// All secret-bearing storage is reached through an explicit closure accessor;
// ordinary formatting/JSON cannot traverse its request or fingerprints.
type hostedAcceptRecord struct {
	meta    hostedAcceptMeta
	private func() hostedAcceptPrivate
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
	SubjectID         string `json:"subject_id,omitempty"`
	SubjectAddress    string `json:"subject_address,omitempty"`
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
}

type hostedAcceptPrivate struct {
	Request                   []byte `json:"request"`
	RequestSHA256             string `json:"request_sha256"`
	TokenSHA256               string `json:"token_sha256"`
	PreparationRequestSHA256  string `json:"preparation_request_sha256"`
	PreparationResponseSHA256 string `json:"preparation_response_sha256"`
}

type hostedAcceptDisk struct {
	hostedAcceptMeta
	hostedAcceptPrivate
}

func hostedAcceptDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func newHostedAcceptRecord(meta hostedAcceptMeta, private hostedAcceptPrivate) *hostedAcceptRecord {
	request := bytes.Clone(private.Request)
	private.Request = nil
	return &hostedAcceptRecord{meta: meta, private: func() hostedAcceptPrivate {
		copy := private
		copy.Request = bytes.Clone(request)
		return copy
	}}
}

func hostedAcceptFile(root, bindingID string) awconfig.RecoveryFile {
	return hostedAcceptFileAt(root, bindingID, false)
}

func hostedAcceptFileAt(root, bindingID string, global bool) awconfig.RecoveryFile {
	dir := "hosted"
	if global {
		dir = "hosted-global"
	}
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: root}, Name: filepath.Join(standinghome.AdmissionsDir, dir, bindingID+".json")}
}

func (m hostedAcceptMeta) subject() (id, scope, nameField string) {
	if m.SubjectID != "" {
		return m.SubjectID, awid.IdentityModeGlobal, "name"
	}
	return m.MemberDIDKey, awid.IdentityModeLocal, "alias"
}

func (m hostedAcceptMeta) matchesCertificate(cert *awid.TeamCertificate) bool {
	_, scope, _ := m.subject()
	if cert.Team != m.TeamID || cert.TeamDIDKey != m.TeamDIDKey || cert.MemberDIDKey != m.MemberDIDKey ||
		cert.CertificateID != m.CertificateID || cert.Alias != m.Alias || cert.IdentityScope != scope || cert.MemberDIDAW != m.SubjectID {
		return false
	}
	return cert.MemberAddress == "" || cert.MemberAddress == m.SubjectAddress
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
	if m.State == "refused" && m.AdmissionID == "" {
		return errors.New("refused original slot")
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
	id, scope, nameField := m.subject()
	if scope == awid.IdentityModeGlobal {
		_, addressName, err := parseAddress(m.SubjectAddress)
		if err != nil || !awid.RegisteredIDValid(id) || addressName != m.Alias ||
			m.BindingID != m.InviteID || m.AttemptKey != m.InviteID || m.IntentSHA256 != p.RequestSHA256 {
			return errors.New("original global subject and invitation coordinates")
		}
	}
	if err := closedMembers(body, "retained hosted request", "token", "subject_id", "subject_did_key", "subject_id_chain", "identity_scope", nameField); err != nil {
		return errors.New("original request shape")
	}
	if body["subject_id"] != id || body["subject_did_key"] != m.MemberDIDKey || body["identity_scope"] != scope || body[nameField] != m.Alias {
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
	if err != nil || chain.Leaf().ID() != id || chain.Leaf().Domain() != m.SubjectDomain || chain.Leaf().Parent().ID() != m.CreatorID {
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
		if err != nil || !m.matchesCertificate(cert) {
			return errors.New("original certificate")
		}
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
	return readHostedAcceptIndexAt(root, false)
}

func readHostedAcceptIndexAt(root string, global bool) (map[string]*hostedAcceptRecord, error) {
	path, err := hostedAcceptFileAt(root, "unused", global).Path()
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
		record, err := readHostedAcceptRecordFileAt(root, id, global)
		if err != nil {
			return nil, err
		}
		if record == nil {
			return nil, seatBindingUnavailable("a hosted admission record disappeared during the complete index read")
		}
		subjectID, _, _ := record.meta.subject()
		key := record.meta.TeamID + "\x00" + subjectID
		if subjects[key] {
			return nil, seatBindingMismatch("the hosted admission index contains competing original admissions")
		}
		subjects[key] = true
		records[id] = record
	}
	return records, nil
}

func readHostedAcceptRecordFile(root, bindingID string) (*hostedAcceptRecord, error) {
	return readHostedAcceptRecordFileAt(root, bindingID, false)
}

func readHostedAcceptRecordFileAt(root, bindingID string, global bool) (*hostedAcceptRecord, error) {
	if !seatBindingUUIDPattern.MatchString(bindingID) {
		return nil, seatBindingInputRefusal("the hosted admission requires the binding's canonical UUID")
	}
	file := hostedAcceptFileAt(root, bindingID, global)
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
	members := hostedAcceptRecordMembers
	if global {
		members += " subject_id subject_address"
	}
	if err := closedMembers(object, "the hosted admission record", strings.Fields(members)...); err != nil {
		return nil, seatBindingMismatch("the hosted admission record has noncanonical members; keep its original bytes and check the retained attempt")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var disk hostedAcceptDisk
	if dec.Decode(&disk) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, seatBindingMismatch("the hosted admission record is malformed; it is kept unchanged")
	}
	r := newHostedAcceptRecord(disk.hostedAcceptMeta, disk.hostedAcceptPrivate)
	if (r.meta.SubjectID != "") != global || (r.meta.SubjectAddress != "") != global || r.check(bindingID) != nil {
		return nil, seatBindingMismatch("the hosted admission record does not hold together; it is kept unchanged")
	}
	return r, nil
}

func writeHostedAcceptRecord(root string, r *hostedAcceptRecord) error {
	if err := r.check(r.meta.BindingID); err != nil {
		return seatBindingMismatch("the hosted admission record cannot be retained; keep the original attempt")
	}
	// Production callers hold H's marker lock across this full-index decision
	// and the durable write. A new binding cannot replace a used original slot.
	global := r.meta.SubjectID != ""
	records, err := readHostedAcceptIndexAt(root, global)
	if err != nil {
		return err
	}
	subjectID, _, _ := r.meta.subject()
	for id, original := range records {
		otherSubjectID, _, _ := original.meta.subject()
		if id != r.meta.BindingID && original.meta.TeamID == r.meta.TeamID && otherSubjectID == subjectID {
			return seatBindingMismatch("the seat already keeps an original hosted admission to this team; continue that binding and attempt")
		}
		if id == r.meta.BindingID && !sameHostedAcceptOriginal(original, r) {
			return seatBindingMismatch("the original hosted request cannot be replaced; continue its binding and attempt")
		}
	}
	raw, err := json.Marshal(hostedAcceptDisk{r.meta, r.private()})
	if err != nil {
		return seatBindingUnavailable("the original hosted admission cannot be encoded")
	}
	if err := hostedAcceptFileAt(root, r.meta.BindingID, global).Write(append(raw, '\n')); err != nil {
		return seatBindingUnavailable("the original hosted admission cannot be retained; do not send another request")
	}
	return nil
}
