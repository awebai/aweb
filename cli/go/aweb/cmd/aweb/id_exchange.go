package main

// aw's ID-child exchange (cli/go/cmd/aw/id_child.go and id_parent.go at
// 8a93651be7), copied for the standing home: an issuer fixes an invitation,
// receives a request and approves it; a subject requests and imports. It
// carries B10's two lanes (docs/design/aweb-cli.md:600-642): a self-held
// person (--human) signs their registered machine, and a machine signs its
// local seat. It differs from aw only where the standing home does:
//   - an agent issuer and every subject are the selected standing home: aw's
//     identity.yaml, signing.key and installed chain, the chain read through
//     the standing record reader; a person issuer is aw's HumanRecord and
//     keychain signer (id_exchange_issuer.go);
//   - status comes only from the selected registry pin, through registrysel,
//     which refuses the frozen registry and a domain whose _awid record names
//     another, before any registry request;
//   - every local read-modify-write holds its lock, and no registry request
//     is made under it: the identity is selected under the lock, evidence is
//     read without it, and each writer rechecks under the lock it writes
//     under that the selected identity, key, chain and pin are unchanged
//     before writing (docs/design/aweb-cli.md §3.1);
//   - import's --registry sets a fresh home's pin (docs/design/aweb-cli.md:608);
//   - a registered machine's import registers its leaf and reads it back
//     before it installs (id_exchange_registered.go).
// Not carried: namespace-root signing (--as-root, --root-parent), hosted
// invitations, re-sign (--resign) and adoption of an installed chain.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

var invitationIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// standingIdentity is the selected home's own identity, key and chain.
type standingIdentity struct {
	home     standinghome.Home
	record   *awconfig.WorktreeIdentity
	key      ed25519.PrivateKey
	id       string
	chain    map[string]any
	resolver awid.TXTResolver
}

// selectStandingIdentity reads the home's identity, key and chain together
// under the standing-home lock, so the selection is one writer's state.
func selectStandingIdentity(home standinghome.Home, resolver awid.TXTResolver) (*standingIdentity, error) {
	var self *standingIdentity
	err := withHomeLock(home, func() error {
		var err error
		self, err = loadStandingIdentity(home, resolver)
		return err
	})
	return self, err
}

// unchanged refuses unless the home still holds the identity s was selected
// from: the same record, with its registry pin, and the same installed chain.
// The same record means the same signing key, since loading refuses a key
// the record does not name. Each writer calls it under the lock it writes
// under, so nothing is written for, or signed by, a former identity of the
// home.
func (s *standingIdentity) unchanged() error {
	current, err := loadStandingIdentity(s.home, s.resolver)
	if err != nil {
		return fmt.Errorf("%s changed after %s was selected: %w", s.home.Root, s.id, err)
	}
	if !reflect.DeepEqual(current.record, s.record) || !reflect.DeepEqual(current.chain, s.chain) {
		return fmt.Errorf("%s changed after %s was selected; nothing was written", s.home.Root, s.id)
	}
	return nil
}

func loadStandingIdentity(home standinghome.Home, resolver awid.TXTResolver) (*standingIdentity, error) {
	record, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, standinghome.IdentityFile))
	if err != nil {
		return nil, err
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return nil, err
	}
	if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != record.DID {
		return nil, fmt.Errorf("%s's signing.key is not the key its identity names", home.Root)
	}
	chain, err := standinghome.LoadInstalledChain(home.Root)
	if err != nil {
		return nil, err
	}
	id := record.StableID
	if id == "" {
		id = record.DID
	}
	return &standingIdentity{home: home, record: record, key: key, id: id, chain: chain, resolver: resolver}, nil
}

type idChildInviteRequest struct {
	Kind      string
	Recipient string
	// SubjectID is the person's registered machine: --subject-id.
	SubjectID string
	// SubjectKey is its key, when the caller made it: else the registry is
	// asked. The approval reads the key again before anything is signed.
	SubjectKey string
	Expires    time.Duration
	Resolver   awid.TXTResolver
	Now        func() time.Time
	// Retain, when set, runs under the issuer's lock before the invitation
	// is written, with the store and the new invitation. It may stamp the
	// invitation, refuse, or return a kept invitation to answer in its
	// place, writing nothing.
	Retain func(store awid.IDInvitationStore, inv *awid.IDInvitation) (*awid.IDInvitation, error)
}

type idChildInviteOutput struct {
	InvitationID string         `json:"invitation_id"`
	Parent       map[string]any `json:"parent"`
	Domain       string         `json:"domain"`
	Kind         string         `json:"kind"`
	ExpiresAt    string         `json:"expires_at"`
}

// executeIDChildInvite is aw's executeIDChildInvite (cmd/aw/id_child.go:310-345).
// A person's invitation is for their registered machine, named by
// --subject-id: it retains the machine's DID and its key as the registry maps
// them now, and binds only a request for exactly those (aweb-cli.md:619).
// An agent's invitation is for a local seat and names no subject.
func executeIDChildInvite(ctx context.Context, sel issuerSelection, req idChildInviteRequest) (idChildInviteOutput, error) {
	if req.Kind != "human" && req.Kind != "agent" {
		return idChildInviteOutput{}, usage("--kind must be human or agent")
	}
	if strings.TrimSpace(req.Recipient) == "" {
		return idChildInviteOutput{}, usage("--recipient is required: your private note of who the invitation is for")
	}
	if req.Expires <= 0 {
		return idChildInviteOutput{}, usage("--expires must be positive")
	}
	issuer, err := selectChildIssuer(ctx, sel, req.Resolver)
	if err != nil {
		return idChildInviteOutput{}, err
	}
	defer issuer.close()
	if req.Kind == "human" && issuer.root == nil {
		return idChildInviteOutput{}, usage("only the namespace root (--as-root) invites a person; this issuer invites agents")
	}
	subjectID := strings.TrimSpace(req.SubjectID)
	var subject *awid.IDInvitationSubject
	switch {
	case issuer.root != nil && subjectID != "":
		return idChildInviteOutput{}, usage("--subject-id names a person's registered machine; the namespace root invites without it")
	case issuer.person != nil && subjectID == "":
		return idChildInviteOutput{}, usage("--subject-id is required: the registered DID of the machine this person signs for")
	case issuer.person == nil && subjectID != "":
		return idChildInviteOutput{}, usage("--subject-id names a person's registered machine; a machine invites its local seat without it")
	case issuer.person != nil:
		key := req.SubjectKey
		if key == "" {
			var err error
			if key, err = currentSubjectKey(ctx, req.Resolver, issuer.pin, subjectID); err != nil {
				return idChildInviteOutput{}, err
			}
		}
		subject = &awid.IDInvitationSubject{ID: subjectID, Key: key}
	}
	id, err := newInvitationID()
	if err != nil {
		return idChildInviteOutput{}, err
	}
	now := time.Now
	if req.Now != nil {
		now = req.Now
	}
	inv := &awid.IDInvitation{
		InvitationID: id,
		Mode:         awid.IDInvitationSelfCustodial,
		Parent:       issuer.parent,
		Domain:       issuer.domain,
		Kind:         req.Kind,
		Recipient:    strings.TrimSpace(req.Recipient),
		ExpiresAt:    now().Add(req.Expires).UTC().Format("2006-01-02T15:04:05Z"),
		Subject:      subject,
	}
	if err := issuer.lock(func() error {
		if err := issuer.unchanged(); err != nil {
			return err
		}
		if req.Retain != nil {
			kept, err := req.Retain(issuer.invitations, inv)
			if err != nil {
				return err
			}
			if kept != nil {
				inv = kept
				return nil
			}
		}
		return issuer.invitations.PutInvitation(inv)
	}); err != nil {
		return idChildInviteOutput{}, err
	}
	return idChildInviteOutput{InvitationID: inv.InvitationID, Parent: inv.Parent, Domain: inv.Domain, Kind: inv.Kind, ExpiresAt: inv.ExpiresAt}, nil
}

func newInvitationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// idChildRequestOutput is a request as the issuer reviews it (aw's, without
// the re-sign fields this client does not carry).
type idChildRequestOutput struct {
	RequestID      string         `json:"request_id"`
	Operation      string         `json:"operation"`
	InvitationID   string         `json:"invitation_id,omitempty"`
	State          string         `json:"state"`
	ID             string         `json:"id"`
	Domain         string         `json:"domain"`
	Parent         map[string]any `json:"parent"`
	Kind           string         `json:"kind"`
	Fingerprint    string         `json:"fingerprint"`
	InvitationVoid bool           `json:"invitation_void"`
	CertificateID  string         `json:"certificate_id,omitempty"`
	Purpose        string         `json:"purpose,omitempty"`
	ExpiresAt      string         `json:"expires_at,omitempty"`
	Recipient      string         `json:"recipient,omitempty"`
}

func requestOutput(inv *awid.IDInvitation) (idChildRequestOutput, error) {
	record := inv.Request
	req, err := awid.DecodeIDCertificateRequest([]byte(record.Request))
	if err != nil {
		return idChildRequestOutput{}, err
	}
	fingerprint, err := awid.IDKeyFingerprint(req.SubjectKey())
	if err != nil {
		return idChildRequestOutput{}, err
	}
	return idChildRequestOutput{
		RequestID: record.RequestID, Operation: string(req.Operation()), State: record.State,
		ID: req.ID(), Domain: req.Domain(), Parent: req.Parent().Fields(), Kind: string(req.Kind()),
		Fingerprint: fingerprint, CertificateID: record.NewCertificateID,
		Purpose: inv.Purpose, InvitationID: inv.InvitationID, InvitationVoid: inv.Void, ExpiresAt: inv.ExpiresAt, Recipient: inv.Recipient,
	}, nil
}

// executeIDChildReceive is aw's executeIDChildReceive
// (cmd/aw/id_child.go:372-418) for issue requests.
func executeIDChildReceive(ctx context.Context, sel issuerSelection, raw []byte, resolver awid.TXTResolver) (idChildRequestOutput, error) {
	issuer, err := selectChildIssuer(ctx, sel, resolver)
	if err != nil {
		return idChildRequestOutput{}, err
	}
	defer issuer.close()
	req, err := awid.DecodeIDCertificateRequest(raw)
	if err != nil {
		return idChildRequestOutput{}, err
	}
	if req.Operation() == awid.IDCertificateRequestResign {
		return idChildRequestOutput{}, usage("re-sign requests are not carried by this client")
	}
	var inv *awid.IDInvitation
	if err := issuer.lock(func() error {
		if err := issuer.unchanged(); err != nil {
			return err
		}
		var err error
		inv, err = awid.ReceiveIDChildRequest(issuer.invitations, issuer.parent, raw)
		return err
	}); err != nil {
		return idChildRequestOutput{}, err
	}
	return requestOutput(inv)
}

func findReceivedRequest(issuer *childIssuer, requestID string) (*awid.IDInvitation, error) {
	inv, err := awid.FindIDInvitationForRequest(issuer.invitations, requestID)
	if err != nil {
		return nil, err
	}
	if inv == nil {
		return nil, usage("no received request %s", requestID)
	}
	return inv, nil
}

// listIDChildRequests is aw's listIDChildRequests (cmd/aw/id_child.go:519-541)
// for issue requests. Private invitation notes are not listed.
func listIDChildRequests(ctx context.Context, sel issuerSelection) ([]awid.IDChildRequest, error) {
	issuer, err := selectChildIssuer(ctx, sel, nil)
	if err != nil {
		return nil, err
	}
	defer issuer.close()
	return awid.IDChildRequests(issuer.invitations)
}

// showIDChildRequest is aw's showIDChildRequest (cmd/aw/id_child.go:543-554).
func showIDChildRequest(ctx context.Context, sel issuerSelection, requestID string) (idChildRequestOutput, error) {
	issuer, err := selectChildIssuer(ctx, sel, nil)
	if err != nil {
		return idChildRequestOutput{}, err
	}
	defer issuer.close()
	inv, err := findReceivedRequest(issuer, requestID)
	if err != nil {
		return idChildRequestOutput{}, err
	}
	return requestOutput(inv)
}

// executeIDChildRefuse is aw's executeIDChildRefuse
// (cmd/aw/id_child.go:556-574) for issue requests.
func executeIDChildRefuse(ctx context.Context, sel issuerSelection, requestID string) error {
	issuer, err := selectChildIssuer(ctx, sel, nil)
	if err != nil {
		return err
	}
	defer issuer.close()
	return issuer.lock(func() error {
		if err := issuer.unchanged(); err != nil {
			return err
		}
		if _, err := findReceivedRequest(issuer, requestID); err != nil {
			return err
		}
		return awid.RefuseIDChildRequest(issuer.invitations, requestID)
	})
}

// executeIDChildApprove is aw's executeIDChildApprove
// (cmd/aw/id_child.go:620-697) for the three issuers this client carries.
// Evidence is read, and a person asked, before the lock; under it the issuer's
// selection is checked again and the library rereads the request and signs
// only that one.
//
// The namespace root approving a person confirms, at an interactive
// terminal, the fingerprint the person told it (aw :640-656); the root's
// status, and its record, are read after that wait.
//
// A person approving their registered machine (an invitation with a subject)
// does it at an interactive terminal, confirming the fingerprint they were
// told by the machine's terminal (aweb-cli.md:623, B10 §3 step 4). The
// machine's current key is read before the lock and, under it, must still be
// the invitation's subject and the request's key; otherwise nothing is signed
// (aweb-cli.md:770-774).
func executeIDChildApprove(ctx context.Context, sel issuerSelection, requestID string, resolver awid.TXTResolver) ([]byte, error) {
	return executeIDChildApproveWith(ctx, sel, requestID, resolver, nil)
}

// issuerEvidence is an issuer's status, as an approval read it.
type issuerEvidence struct {
	evidence     *awid.IDChainEvidence
	id, registry string
	// at is the wall clock when the read began.
	at time.Time
}

// current is the evidence, aged to now, when it is of issuer id at registry
// and still fresh, and otherwise nil.
func (e *issuerEvidence) current(id, registry string) *awid.IDChainEvidence {
	if e == nil || e.evidence == nil || e.evidence.AgeSeconds == nil || e.id != id || !awid.SameRegistryOrigin(e.registry, registry) {
		return nil
	}
	aged := *e.evidence
	age := *e.evidence.AgeSeconds + time.Now().Round(0).Sub(e.at).Seconds()
	if aged.AgeSeconds = &age; awid.StatusCacheFreshness(&age) != awid.IDStatusFresh {
		return nil
	}
	return &aged
}

// idChildApproveGuard decides before the library signs or answers a kept
// response: Check, when given, may refuse on the issuer's live evidence for a
// pending request; Decide may refuse under the issuer's lock; and Options go
// to the approval.
type idChildApproveGuard struct {
	Check   func(evidence *awid.IDChainEvidence) error
	Decide  func(invitations awid.IDInvitationStore) error
	Options []awid.IDExchangeOption
}

// executeIDChildApproveWith is executeIDChildApprove with guard, when given,
// deciding under the issuer's lock.
func executeIDChildApproveWith(ctx context.Context, sel issuerSelection, requestID string, resolver awid.TXTResolver, guard *idChildApproveGuard) ([]byte, error) {
	response, _, err := approveIDChild(ctx, sel, requestID, resolver, guard)
	return response, err
}

// approveIDChild also answers the issuer's evidence, when it read it: none
// for a request already issued.
func approveIDChild(ctx context.Context, sel issuerSelection, requestID string, resolver awid.TXTResolver, guard *idChildApproveGuard) ([]byte, *issuerEvidence, error) {
	issuer, err := selectChildIssuer(ctx, sel, resolver)
	if err != nil {
		return nil, nil, err
	}
	defer issuer.close()
	inv, err := findReceivedRequest(issuer, requestID)
	if err != nil {
		return nil, nil, err
	}
	pending := inv.Request.State == awid.IDRequestPending
	child, err := awid.DecodeIDCertificateRequest([]byte(inv.Request.Request))
	if err != nil {
		return nil, nil, err
	}
	childID := child.ID()
	if issuer.person != nil && pending && inv.Subject == nil {
		return nil, nil, usage("request %s is not for a registered machine this person invited with --subject-id", requestID)
	}
	var evidence *awid.IDChainEvidence
	var read *issuerEvidence
	var subjectKey string
	approval := awid.IDHumanApproval{}
	if pending {
		if issuer.root != nil && string(child.Kind()) == "human" {
			if approval, err = confirmFingerprint(issuer.root.Terminal, issuer.root.Confirm, issuer.root.Show, inv, "approving a person needs the namespace root at the terminal"); err != nil {
				return nil, nil, err
			}
		}
		read = &issuerEvidence{id: issuer.id, registry: issuer.pin, at: time.Now().Round(0)}
		if evidence, err = issuer.evidence(ctx, childID, child.SubjectKey()); err != nil {
			if guard != nil {
				return nil, nil, seatBindingUnavailable("read the issuer's identity status: %v", err)
			}
			return nil, nil, err
		}
		read.evidence = evidence
		if guard != nil && guard.Check != nil {
			if err := guard.Check(evidence); err != nil {
				return nil, nil, err
			}
		}
		if inv.Subject != nil {
			if subjectKey, err = currentSubjectKey(ctx, resolver, issuer.pin, inv.Subject.ID); err != nil {
				return nil, nil, err
			}
			if approval, err = confirmMachineApproval(issuer.person, inv); err != nil {
				return nil, nil, err
			}
		}
	}
	var response []byte
	err = issuer.lock(func() error {
		if err := issuer.unchanged(); err != nil {
			return err
		}
		if pending && inv.Subject != nil {
			if err := subjectStillBound(issuer, requestID, inv.Subject, subjectKey); err != nil {
				return err
			}
		}
		var options []awid.IDExchangeOption
		if guard != nil {
			if err := guard.Decide(issuer.invitations); err != nil {
				return err
			}
			options = guard.Options
		}
		var err error
		response, err = awid.ApproveIDChildRequest(issuer.invitations, issuer.issuance, requestID, approval, issuer.parentChain, evidence, issuer.signer("issue the certificate of "+childID), time.Now(), options...)
		return err
	})
	return response, read, err
}

// confirmMachineApproval is aw's terminal confirmation of a human child
// (cmd/aw/id_child.go:640-656), which B10 requires when a person approves
// their registered machine: the person, at an interactive terminal, sees the
// exact retained request and confirms its fingerprint. A no signs nothing.
func confirmMachineApproval(person *personSelection, inv *awid.IDInvitation) (awid.IDHumanApproval, error) {
	if person == nil {
		return awid.IDHumanApproval{}, usage("only a person approves a registered machine")
	}
	return confirmFingerprint(person.Terminal, person.Confirm, person.Show, inv, "approving a registered machine needs its person at the terminal")
}

// confirmFingerprint is aw's confirmation at the terminal (cmd/aw/id_child.go:
// 640-656): the issuer sees the exact retained request and confirms the
// fingerprint of its key. needs is the refusal when no one is at the
// terminal; a no signs nothing.
func confirmFingerprint(terminal func() error, confirm awid.ConfirmPrompt, show io.Writer, inv *awid.IDInvitation, needs string) (awid.IDHumanApproval, error) {
	if err := terminal(); err != nil {
		return awid.IDHumanApproval{}, fmt.Errorf("%s: %w", needs, err)
	}
	out, err := requestOutput(inv)
	if err != nil {
		return awid.IDHumanApproval{}, err
	}
	if show != nil {
		_, _ = fmt.Fprint(show, formatIDChildRequest(out))
	}
	confirmed, err := confirm(fmt.Sprintf("Fingerprint %s. Does it match what %s told you? [y/N] ", out.Fingerprint, out.Recipient))
	if err != nil {
		return awid.IDHumanApproval{}, err
	}
	if !confirmed {
		return awid.IDHumanApproval{}, &awid.IDCertificateError{Code: "human_approval_required"}
	}
	return awid.IDHumanApproval{Interactive: true, Confirmed: true}, nil
}

// subjectStillBound holds, under the issuer's lock, when the invitation's
// retained subject is the bound request's ID and key and the registry's
// current key read before the lock.
func subjectStillBound(issuer *childIssuer, requestID string, subject *awid.IDInvitationSubject, currentKey string) error {
	inv, err := findReceivedRequest(issuer, requestID)
	if err != nil {
		return err
	}
	if inv.Subject == nil || *inv.Subject != *subject {
		return &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	request, err := awid.DecodeIDCertificateRequest([]byte(inv.Request.Request))
	if err != nil {
		return err
	}
	if request.ID() != subject.ID || request.SubjectKey() != subject.Key || currentKey != subject.Key {
		return fmt.Errorf("%s's key is no longer the one this invitation was made for; nothing was signed", subject.ID)
	}
	return nil
}

// requester is aw's requester (cmd/aw/id_parent.go:120-133): who asks a
// parent for its own certificate. The standing home's identity fills it, or
// a self-held person prepared on this machine for the request exchange. Every
// write runs under its lock and first checks unchanged.
type requester struct {
	id        string
	didKey    string
	domain    string
	kind      string
	dir       string
	chained   bool
	resolver  awid.TXTResolver
	signer    func(description string) awid.IDCertificateSigner
	lock      func(write func() error) error
	unchanged func() error
	close     func()
	// standing is the standing home's selected identity; nil for a person.
	standing *standingIdentity
	// prepared is the selected person's record and chain; nil for the
	// standing home.
	prepared *preparedPerson
}

func (r *requester) requests() awconfig.IDRequestFileStore {
	return awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(r.dir)}
}

func selectRequester(home standinghome.Home, domain string, resolver awid.TXTResolver) (*requester, error) {
	self, err := selectStandingIdentity(home, resolver)
	if err != nil {
		return nil, err
	}
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return nil, usage("--domain is required: the namespace of the parent's invitation")
	}
	return &requester{
		id: self.id, didKey: self.record.DID, domain: domain, kind: "agent", dir: home.Root,
		chained: self.chain != nil, resolver: self.resolver,
		signer:    func(string) awid.IDCertificateSigner { return awid.KeySigner(self.key) },
		lock:      func(write func() error) error { return withHomeLock(home, write) },
		unchanged: self.unchanged,
		close:     func() {},
		standing:  self,
	}, nil
}

// selectPersonRequester is aw's --human requester (cmd/aw/id_parent.go:171-205):
// a human prepared on this machine for the request exchange, signing through
// their keychain at a terminal. The record and chain are selected under the
// person's lock and rechecked at each write, and after the passphrase prompt
// before the signature is used.
func selectPersonRequester(p *personSelection, domainFlag string, resolver awid.TXTResolver) (*requester, error) {
	domain, err := normalizeIDCreateDomain(p.Domain, false)
	if err != nil {
		return nil, err
	}
	if flag := strings.TrimSpace(domainFlag); flag != "" && awconfig.NormalizeDomain(flag) != domain {
		return nil, usage("--domain and --human-domain name different domains; with --human, both name the person's domain")
	}
	if err := p.Terminal(); err != nil {
		return nil, fmt.Errorf("--human signs as %s: %w", p.ID, err)
	}
	id := strings.TrimSpace(p.ID)
	rec, err := awconfig.LoadHumanRecord(domain, id)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.Path != awconfig.HumanPathRequest {
		return nil, usage("no human %s prepared on this machine for a request in %s (prepare it with `aweb id human init --domain %s`)", id, domain, domain)
	}
	dir, err := awconfig.HumanRecordDir(domain, rec.StableID)
	if err != nil {
		return nil, err
	}
	lock := humanRecordLock(dir)
	var selected *preparedPerson
	if err := lock(func() error {
		var err error
		selected, err = loadPreparedPerson(domain, id, dir)
		return err
	}); err != nil {
		return nil, err
	}
	show := p.Show
	if show == nil {
		show = os.Stderr
	}
	session := newHumanSigningSession(selected.record, p.Keychain, p.Prompt, show)
	session.operation = "aweb id parent"
	session.watchSignals()
	r := &requester{
		id: selected.record.StableID, didKey: selected.record.DIDKey, domain: domain, kind: "human", dir: dir,
		chained: selected.chain != nil, resolver: resolver, lock: lock, close: session.close, prepared: selected,
	}
	r.unchanged = func() error {
		current, err := loadPreparedPerson(domain, id, dir)
		if err != nil {
			return fmt.Errorf("human %s changed after it was selected: %w", id, err)
		}
		if !reflect.DeepEqual(current, r.prepared) {
			return fmt.Errorf("human %s changed after it was selected; nothing was signed", id)
		}
		return nil
	}
	r.signer = func(description string) awid.IDCertificateSigner {
		sign := session.certificateSigner(description)
		return func(payload []byte) (string, []byte, error) {
			key, signature, err := sign(payload)
			if err != nil {
				return "", nil, err
			}
			if err := r.unchanged(); err != nil {
				return "", nil, err
			}
			return key, signature, nil
		}
	}
	return r, nil
}

// preparedPerson is a person's record and installed chain as one selection.
type preparedPerson struct {
	record *awconfig.HumanRecord
	chain  map[string]any
}

func loadPreparedPerson(domain, id, dir string) (*preparedPerson, error) {
	rec, err := awconfig.LoadHumanRecord(domain, id)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.Path != awconfig.HumanPathRequest {
		return nil, fmt.Errorf("no human %s prepared on this machine for a request in %s", id, domain)
	}
	installed, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil {
		return nil, err
	}
	selected := &preparedPerson{record: rec}
	if installed != nil {
		selected.chain = installed.Bundle
	}
	return selected, nil
}

type idParentRequestInput struct {
	InvitationID string
	Parent       string
	Domain       string
	// RootParent names the namespace as the parent: a person's first
	// certificate, or a local did:key seat's, issued by the namespace root.
	RootParent bool
	// Person selects a self-held person as the requester in place of the
	// standing home.
	Person   *personSelection
	Resolver awid.TXTResolver
	// Retain, when set, runs under the requester's lock before the request
	// is kept, with the store and the new record. It may stamp the record,
	// refuse, or return a kept record to answer in its place, keeping
	// nothing new.
	Retain func(store awconfig.IDRequestFileStore, request *awconfig.IDOutgoingRequest) (*awconfig.IDOutgoingRequest, error)
	// Replaces is the certificate ID of the registered head a move replaces
	// (aweb machine re-parent): the request is made for an identity whose
	// chain is installed, kept as the record's ReplacesCertificateID, and its
	// import registers at that expected head, as aw's registered adoption does
	// (cmd/aw/id_parent.go:280-309,617).
	Replaces string
}

type idParentRequestOutput struct {
	RequestID    string `json:"request_id"`
	InvitationID string `json:"invitation_id"`
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Fingerprint  string `json:"fingerprint"`
}

// executeIDParentRequest is aw's executeIDParentRequest
// (cmd/aw/id_parent.go:241-320) without adoption: the standing home's agent
// asks an identity parent (a local did:key seat, or a registered machine
// asking its person), a local did:key seat asks the namespace root of the
// invitation's domain, or a prepared person asks the namespace root of their
// domain.
func executeIDParentRequest(home standinghome.Home, in idParentRequestInput) (idParentRequestOutput, []byte, error) {
	if !invitationIDPattern.MatchString(in.InvitationID) {
		return idParentRequestOutput{}, nil, usage("--invitation-id is required: the ID of the invitation your parent fixed")
	}
	parentID := strings.TrimSpace(in.Parent)
	var parent map[string]any
	switch {
	case in.RootParent && parentID != "":
		return idParentRequestOutput{}, nil, usage("--parent and --root-parent name different parents; choose one")
	case in.RootParent:
	case strings.HasPrefix(parentID, "did:aw:") || strings.HasPrefix(parentID, "did:key:"):
		parent = map[string]any{"kind": "identity", "id": parentID}
	default:
		return idParentRequestOutput{}, nil, usage("name the parent: --parent <did:aw|did:key> or --root-parent")
	}
	var r *requester
	var err error
	if in.Person != nil {
		r, err = selectPersonRequester(in.Person, in.Domain, in.Resolver)
	} else {
		r, err = selectRequester(home, in.Domain, nil)
	}
	if err != nil {
		return idParentRequestOutput{}, nil, err
	}
	defer r.close()
	// An unregistered local parent can issue carried local agents, but cannot
	// parent a human (docs/id-certificates.md §§2-3).
	if strings.HasPrefix(parentID, "did:key:") && r.kind != "agent" {
		return idParentRequestOutput{}, nil, usage("a local did:key parent can issue only a local did:key agent; use a registered parent for registered children")
	}
	// From a standing home, the namespace root parents only a local did:key
	// agent: a root -> local agent chain (docs/id-certificates.md:691), as
	// aw's current agent asks its root (cmd/aw/id_parent.go:241-256). A
	// registered identity's first certificate is not asked of the root here.
	if in.RootParent && in.Person == nil && !strings.HasPrefix(r.id, "did:key:") {
		return idParentRequestOutput{}, nil, usage("--root-parent asks for a person's first certificate or a local did:key seat's; %s is registered: select the person with --human, or ask from a local seat", r.id)
	}
	if r.standing != nil && strings.HasPrefix(r.id, "did:aw:") && strings.TrimSpace(r.standing.record.RegistryURL) == "" {
		return idParentRequestOutput{}, nil, usage("%s records no registry, so its certificate cannot be registered and read back", r.id)
	}
	if r.chained && in.Replaces == "" {
		return idParentRequestOutput{}, nil, usage("%s already has an installed ID chain", r.id)
	}
	if in.Replaces != "" && (!r.chained || !strings.HasPrefix(r.id, "did:aw:")) {
		return idParentRequestOutput{}, nil, usage("only a registered identity with an installed chain moves to another parent; %s has none", r.id)
	}
	if parent == nil {
		parent = map[string]any{"kind": "namespace", "id": r.domain}
	}
	requestID, err := newInvitationID()
	if err != nil {
		return idParentRequestOutput{}, nil, err
	}
	request := map[string]any{
		"v": 1, "type": "aweb.id-certificate-request", "request_id": requestID, "operation": "issue",
		"id": r.id, "domain": r.domain, "parent": parent, "kind": r.kind, "subject_key": r.didKey,
		"invitation_id": in.InvitationID, "old_certificate": nil,
	}
	raw, err := awid.SignIDCertificateRequest(request, r.signer("request its certificate from "+fmt.Sprint(parent["id"])))
	if err != nil {
		return idParentRequestOutput{}, nil, err
	}
	if err := r.lock(func() error {
		if err := r.unchanged(); err != nil {
			return err
		}
		outgoing := &awconfig.IDOutgoingRequest{RequestID: requestID, InvitationID: in.InvitationID, Request: string(raw), State: awconfig.IDRequestOutstanding, ReplacesCertificateID: in.Replaces}
		if in.Retain != nil {
			kept, err := in.Retain(r.requests(), outgoing)
			if err != nil {
				return err
			}
			if kept != nil {
				requestID, raw = kept.RequestID, []byte(kept.Request)
				return nil
			}
		}
		return r.requests().Put(outgoing)
	}); err != nil {
		return idParentRequestOutput{}, nil, err
	}
	fingerprint, err := awid.IDKeyFingerprint(r.didKey)
	if err != nil {
		return idParentRequestOutput{}, nil, err
	}
	return idParentRequestOutput{RequestID: requestID, InvitationID: in.InvitationID, ID: r.id, Kind: r.kind, Fingerprint: fingerprint}, raw, nil
}

type idParentImportInput struct {
	Domain   string
	Registry string
	// Person selects a self-held person, importing their first certificate,
	// in place of the standing home.
	Person   *personSelection
	Resolver awid.TXTResolver
	// Issuer is the issuer's evidence, when this command's approval read it:
	// while it is fresh, the import does not read it again.
	Issuer *issuerEvidence
}

type idParentImportOutput struct {
	RequestID    string `json:"request_id"`
	ID           string `json:"id"`
	Registration string `json:"registration"`
	RegisteredAt string `json:"registered_at,omitempty"`
}

// importRegistry is the registry import reads status from: the home's pin,
// or for a fresh home --registry, which import then pins (aweb-cli.md:608).
func importRegistry(r *requester, flag string) (string, error) {
	pin := strings.TrimSpace(r.standing.record.RegistryURL)
	flag = strings.TrimSpace(flag)
	if flag != "" {
		origin, err := awid.CanonicalServerOrigin(flag)
		if err != nil {
			return "", usage("--registry: %v", err)
		}
		flag = origin
	}
	switch {
	case pin != "" && flag != "" && !awid.SameRegistryOrigin(pin, flag):
		return "", usage("--registry %s is not this home's pinned registry %s", flag, pin)
	case pin != "":
		return pin, nil
	case flag == "":
		return "", usage("--registry is required: this home records no registry, and import pins the one you name")
	}
	return flag, nil
}

// executeIDParentImport is aw's executeIDParentImport
// (cmd/aw/id_parent.go:430-550) without adoption. Registry requests are made
// outside the standing-home lock; each local write rechecks under it.
func executeIDParentImport(ctx context.Context, home standinghome.Home, raw []byte, in idParentImportInput) (idParentImportOutput, error) {
	return executeIDParentImportWith(ctx, home, raw, in, nil)
}

// idParentImportGuard is a guarded import's attempt: Decide checks the kept
// outgoing request under the home lock, and Stamp is kept on it, with the
// exact response, before the chain is installed or the identity pinned. It
// reads no registry: the response is checked against the request it answers
// and Creator, the bound machine, and the admission that follows reads the
// chain's status live.
type idParentImportGuard struct {
	Creator string
	Decide  func(current *awconfig.IDOutgoingRequest) error
	Stamp   *awid.IDEffectStamp
}

// Interruption points of an import, set by tests: each, when it returns an
// error, stops the import there.
var (
	afterGuardedImportRetained   func() error
	insideImportCredentialUpdate func() error
	afterImportChainInstalled    func() error
	afterImportIdentityPinned    func() error
)

func stopAt(point func() error) error {
	if point == nil {
		return nil
	}
	return point()
}

// executeIDParentImportWith is executeIDParentImport with guard, when given,
// keeping its attempt first.
func executeIDParentImportWith(ctx context.Context, home standinghome.Home, raw []byte, in idParentImportInput, guard *idParentImportGuard) (idParentImportOutput, error) {
	if in.Person != nil {
		return executePersonImport(ctx, raw, in)
	}
	response, err := awid.DecodeIDCertificateResponse(raw)
	if err != nil {
		return idParentImportOutput{}, err
	}
	requestID := response.RequestID()
	r, err := selectRequester(home, in.Domain, in.Resolver)
	if err != nil {
		return idParentImportOutput{}, err
	}
	store := r.requests()
	outgoing, err := store.Request(requestID)
	if err != nil {
		return idParentImportOutput{}, err
	}
	if outgoing == nil {
		return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	if outgoing.Response != "" && outgoing.Response != string(raw) {
		return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	registryURL, err := importRegistry(r, in.Registry)
	if err != nil {
		return idParentImportOutput{}, err
	}
	if outgoing.State == awconfig.IDRequestOutstanding {
		var importedChain map[string]any
		if guard != nil {
			offered, err := idexchange.OfferedAdmissionSubject([]byte(outgoing.Request), raw, guard.Creator)
			if err != nil {
				return idParentImportOutput{}, err
			}
			if offered.Subject() != (awid.IDChainSubject{ID: r.id, DIDKey: r.didKey}) {
				return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
			}
			importedChain = offered.Chain()
		} else {
			signed, err := awid.DecodeIDCertificateRequest([]byte(outgoing.Request))
			if err != nil {
				return idParentImportOutput{}, err
			}
			status, err := pinnedStatus(ctx, r.resolver, r.domain, registryURL)
			if err != nil {
				return idParentImportOutput{}, err
			}
			parent, _ := signed.Parent().Fields()["id"].(string)
			evidence := in.Issuer.current(parent, registryURL)
			if evidence == nil {
				subject := awid.IDChainSubject{ID: r.id, DIDKey: r.didKey}
				evidence = status.IDChainEvidence(ctx, response.Chain().Bundle(), subject, r.domain)
			}
			imported, err := awid.ImportIDCertificateResponse(signed.Signed(), raw, evidence, r.domain)
			if err != nil {
				return idParentImportOutput{}, err
			}
			if imported.RegistrationPending {
				return importRegisteredSubject(ctx, home, r, store, outgoing, raw, signed, imported.Chain, registryURL)
			}
			importedChain = imported.Chain
		}
		if err := withHomeLock(home, func() error {
			if err := r.unchanged(); err != nil {
				return err
			}
			current, err := store.Request(requestID)
			if err != nil {
				return err
			}
			if current == nil || current.Request != outgoing.Request || current.State != awconfig.IDRequestOutstanding {
				return &awid.IDCertificateError{Code: "request_binding_mismatch"}
			}
			kept := current.Effects != nil && current.Effects.Import != nil
			switch {
			case guard != nil:
				if err := guard.Decide(current); err != nil {
					return err
				}
				if !kept {
					current.Response = string(raw)
					if current.Effects == nil {
						current.Effects = &awconfig.IDRequestEffects{}
					}
					current.Effects.Import = guard.Stamp
					if err := store.Put(current); err != nil {
						return err
					}
				}
				if err := stopAt(afterGuardedImportRetained); err != nil {
					return err
				}
			case kept:
				return fmt.Errorf("request %s is held by a guarded import, attempt %s: only that attempt completes it", requestID, current.Effects.Import.AttemptKey)
			}
			if err := installChain(home.Root, requestID, raw, importedChain); err != nil {
				return err
			}
			if err := stopAt(afterImportChainInstalled); err != nil {
				return err
			}
			if strings.TrimSpace(r.standing.record.RegistryURL) == "" {
				pinned := *r.standing.record
				pinned.RegistryURL = registryURL
				if err := standinghome.WriteIdentity(home, &pinned, registryURL); err != nil {
					return err
				}
			}
			if err := stopAt(afterImportIdentityPinned); err != nil {
				return err
			}
			current.State, current.Response = awconfig.IDRequestImported, string(raw)
			*outgoing = *current
			return store.Put(current)
		}); err != nil {
			return idParentImportOutput{}, err
		}
	} else if outgoing.Response != string(raw) {
		return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	} else if guard != nil {
		// An import already finished answers a guarded attempt only when
		// the record, read again under the lock, is that attempt's.
		if err := withHomeLock(home, func() error {
			current, err := store.Request(requestID)
			if err != nil {
				return err
			}
			if current == nil {
				return &awid.IDCertificateError{Code: "request_binding_mismatch"}
			}
			return guard.Decide(current)
		}); err != nil {
			return idParentImportOutput{}, err
		}
	}

	return idParentImportOutput{RequestID: requestID, ID: r.id, Registration: outgoing.Registration, RegisteredAt: outgoing.RegisteredAt}, nil
}

// installChain is aw's installParentChain (cmd/aw/id_parent.go:648-663): the
// chain goes in through aw's credential update. The caller holds the
// standing-home lock.
// installedHead is the certificate ID of the head home has installed: the
// one a move to another parent replaces.
func installedHead(home standinghome.Home) (string, error) {
	bundle, err := standinghome.LoadInstalledChain(home.Root)
	if err != nil {
		return "", err
	}
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		return "", err
	}
	return chain.Leaf().CertificateID()
}

func installChain(root, requestID string, response []byte, chain map[string]any) error {
	sum := sha256.Sum256(response)
	op := awconfig.CredentialOperation{Command: "parent-import", Intent: awconfig.CredentialIntent(map[string]any{
		"request_id": requestID, "response_sha256": hex.EncodeToString(sum[:])})}
	return awconfig.UpdateCredentials(root, op, func(begin func() error) error {
		if err := begin(); err != nil {
			return err
		}
		if err := stopAt(insideImportCredentialUpdate); err != nil {
			return err
		}
		return awconfig.SaveInstalledIDChain(root, chain)
	})
}

func readExchangeFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	}
	return os.ReadFile(path)
}

// writeExchangeFile writes an exchange file, refusing to overwrite one, as aw
// does (cmd/aw/id_child.go:718-730).
func writeExchangeFile(cmd *cobra.Command, path string, data []byte) error {
	if path == "" || path == "-" {
		_, err := cmd.OutOrStdout().Write(append(data, '\n'))
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return usage("refusing to overwrite %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
