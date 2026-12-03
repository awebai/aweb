package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"reflect"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// issuerSelection names who issues in the ID-child exchange: the selected
// standing home's own identity, or, with --human, a self-held person on this
// machine.
type issuerSelection struct {
	Home   standinghome.Home
	Person *personSelection
}

// personSelection is aw's --human DID --human-domain D selector, with the
// person's keychain and terminal.
type personSelection struct {
	ID       string
	Domain   string
	Keychain awid.HumanKeyStore
	Prompt   awid.PassphrasePrompt
	Terminal func() error
	Confirm  awid.ConfirmPrompt
	Show     io.Writer
}

// childIssuer is aw's issuer (cmd/aw/id_child.go:155-288) for the two
// issuers this client carries: an agent on the standing home, which issues
// only under its own installed chain, and a self-held person, who signs
// through their keychain at a terminal. Every write runs under lock and
// first checks unchanged, so nothing is written for, or signed by, an
// issuer other than the one selected.
type childIssuer struct {
	id          string
	parent      map[string]any
	parentChain []any
	domain      string
	pin         string
	resolver    awid.TXTResolver
	invitations awconfig.IDInvitationFileStore
	issuance    awconfig.IDIssuanceFileStore
	// evidence is the issuer's own current chain evidence, read from its pin
	// without the lock.
	evidence  func(ctx context.Context) (*awid.IDChainEvidence, error)
	signer    func(description string) awid.IDCertificateSigner
	lock      func(write func() error) error
	unchanged func() error
	person    *personSelection
	close     func()
}

func selectChildIssuer(sel issuerSelection, resolver awid.TXTResolver) (*childIssuer, error) {
	if sel.Person != nil {
		return selectPersonIssuer(sel.Person, resolver)
	}
	return selectAgentIssuer(sel.Home, resolver)
}

func selectAgentIssuer(home standinghome.Home, resolver awid.TXTResolver) (*childIssuer, error) {
	self, err := selectStandingIdentity(home, resolver)
	if err != nil {
		return nil, err
	}
	if self.chain == nil {
		return nil, usage("%s has no installed chain, so it issues no children", self.id)
	}
	checked, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(self.record.RegistryURL) == "" {
		return nil, usage("%s records no registry, so its chain cannot be checked before it issues", self.id)
	}
	issuer := &childIssuer{
		id:          self.id,
		parent:      map[string]any{"kind": "identity", "id": self.id},
		parentChain: checked.SignedCertificates(),
		domain:      checked.Leaf().Domain(),
		pin:         self.record.RegistryURL,
		resolver:    resolver,
		invitations: awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(home.Root)},
		issuance:    awconfig.IDIssuanceFileStore{Dir: awconfig.IdentityIssuanceDir(home.Root)},
		signer:      func(string) awid.IDCertificateSigner { return awid.KeySigner(self.key) },
		lock:        func(write func() error) error { return withHomeLock(home, write) },
		unchanged:   self.unchanged,
		close:       func() {},
	}
	issuer.evidence = func(ctx context.Context) (*awid.IDChainEvidence, error) {
		status, err := pinnedStatus(ctx, resolver, issuer.domain, issuer.pin)
		if err != nil {
			return nil, err
		}
		return status.IDChainEvidence(ctx, self.chain, awid.IDChainSubject{ID: self.id, DIDKey: self.record.DID}, issuer.domain), nil
	}
	return issuer, nil
}

// selectPersonIssuer is aw's --human issuer (cmd/aw/id_child.go:186-205,
// id_create_parent.go:53-114): a registered person's record and installed
// chain, as aw's `id human init` and parent import leave them, and their
// keychain signer. Status comes from the record's registry through
// registrysel, as every standing read does. The issuer lock is aw's, beside
// the person's invitations (cmd/aw/id_child.go:696-708).
func selectPersonIssuer(p *personSelection, resolver awid.TXTResolver) (*childIssuer, error) {
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Domain) == "" {
		return nil, usage("--human and --human-domain are both required")
	}
	domain := awconfig.NormalizeDomain(p.Domain)
	id := strings.TrimSpace(p.ID)
	dir, err := awconfig.HumanRecordDir(domain, id)
	if err != nil {
		return nil, err
	}
	// Taking the lock creates its directory, so a person with no record on
	// this machine is refused before it.
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, usage("no human %s in %s on this machine", id, domain)
	} else if err != nil {
		return nil, err
	}
	invitations := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(dir)}
	lock := humanRecordLock(dir)
	// The record and chain are selected together under the issuer lock, then
	// the lock is released for evidence. The lock orders this issuer's own
	// phases; it does not serialize other writers of the person's record,
	// which unchanged() catches at each write.
	var selected *humanParent
	if err := lock(func() error {
		var err error
		selected, err = loadHumanParent(domain, id)
		return err
	}); err != nil {
		return nil, err
	}
	if strings.TrimSpace(selected.record.RegistryURL) == "" {
		return nil, usage("human %s records no registry, so its chain cannot be checked before it issues", selected.record.StableID)
	}
	show := p.Show
	if show == nil {
		show = os.Stderr
	}
	session := newHumanSigningSession(selected.record, p.Keychain, p.Prompt, show)
	session.operation = "issue a child as human " + selected.record.StableID
	session.watchSignals()
	issuer := &childIssuer{
		id:          selected.record.StableID,
		parent:      map[string]any{"kind": "identity", "id": selected.record.StableID},
		parentChain: selected.chain["certificates"].([]any),
		domain:      domain,
		pin:         selected.record.RegistryURL,
		resolver:    resolver,
		invitations: invitations,
		issuance:    awconfig.IDIssuanceFileStore{Dir: awconfig.IdentityIssuanceDir(selected.dir)},
		lock:        lock,
		unchanged: func() error {
			current, err := loadHumanParent(domain, selected.record.StableID)
			if err != nil {
				return fmt.Errorf("human %s changed after it was selected: %w", selected.record.StableID, err)
			}
			if !reflect.DeepEqual(current.record, selected.record) || !reflect.DeepEqual(current.chain, selected.chain) {
				return fmt.Errorf("human %s changed after it was selected; nothing was signed", selected.record.StableID)
			}
			return nil
		},
		person: p,
		close:  session.close,
	}
	// The first signature may wait on the passphrase prompt, so the person's
	// selection is checked again after it, before the signature is used.
	issuer.signer = func(description string) awid.IDCertificateSigner {
		sign := session.certificateSigner(description)
		return func(payload []byte) (string, []byte, error) {
			key, signature, err := sign(payload)
			if err != nil {
				return "", nil, err
			}
			if err := issuer.unchanged(); err != nil {
				return "", nil, err
			}
			return key, signature, nil
		}
	}
	issuer.evidence = func(ctx context.Context) (*awid.IDChainEvidence, error) {
		status, err := pinnedStatus(ctx, resolver, domain, issuer.pin)
		if err != nil {
			return nil, err
		}
		subject := awid.IDChainSubject{ID: selected.record.StableID, DIDKey: selected.record.DIDKey}
		evidence := status.IDChainEvidence(ctx, selected.chain, subject, domain)
		if err := humanCanIssue(selected.record.StableID, awid.VerifyIDChain(selected.chain, subject, evidence, domain)); err != nil {
			return nil, err
		}
		return evidence, nil
	}
	return issuer, nil
}

// humanRecordLock is the person's lock beside their invitations (aw's issuer
// lock, cmd/aw/id_child.go:696-708), held by each writer of the person's
// records on this machine.
func humanRecordLock(dir string) func(write func() error) error {
	return func(write func() error) error {
		lock, err := awconfig.LockExclusive(awconfig.IdentityInvitationsDir(dir) + ".lock")
		if err != nil {
			return fmt.Errorf("lock the issuer's records: %w", err)
		}
		defer lock.Close()
		return write()
	}
}

type humanParent struct {
	record *awconfig.HumanRecord
	dir    string
	chain  map[string]any
}

// loadHumanParent is aw's (cmd/aw/id_create_parent.go:53-76): a registered
// person on this machine, with an installed chain.
func loadHumanParent(domain, id string) (*humanParent, error) {
	rec, err := awconfig.LoadHumanRecord(domain, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, usage("no human %s in %s on this machine", id, domain)
	}
	if rec.State != awconfig.HumanRegistered {
		return nil, usage("human %s is not registered yet (%s)", id, rec.State)
	}
	dir, err := awconfig.HumanRecordDir(domain, id)
	if err != nil {
		return nil, err
	}
	chain, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil {
		return nil, err
	}
	if chain == nil {
		return nil, fmt.Errorf("human %s has no installed chain in %s", id, dir)
	}
	return &humanParent{record: rec, dir: dir, chain: chain.Bundle}, nil
}

// humanCanIssue is aw's (cmd/aw/id_create_parent.go:104-114): id's own chain
// verifies now as a human's.
func humanCanIssue(id string, verdict awid.IDChainResult) error {
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return fmt.Errorf("human %s cannot issue now: %s", id, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "human" {
		return fmt.Errorf("human %s cannot issue: its chain is not a human's", id)
	}
	return nil
}

// pinnedStatus reads ID status for domain from pin, after checking the pin
// against the domain's _awid record. It makes registry requests, so it is
// never called under an issuer or home lock.
func pinnedStatus(ctx context.Context, resolver awid.TXTResolver, domain, pin string) (*awid.IDStatusClient, error) {
	client, err := registrysel.Client(resolver, pin)
	if err != nil {
		return nil, err
	}
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return nil, err
	}
	return idexchange.StatusFor(client, domain, authority), nil
}

// currentSubjectKey is the registry's current did:key for a registered ID,
// read at pin. It makes registry requests and is never called under a lock.
func currentSubjectKey(ctx context.Context, resolver awid.TXTResolver, pin, id string) (string, error) {
	if !strings.HasPrefix(id, "did:aw:") {
		return "", usage("--subject-id must be a registered did:aw")
	}
	client, err := registrysel.Client(resolver, pin)
	if err != nil {
		return "", err
	}
	resolution, err := client.ResolveKeyAt(ctx, pin, id)
	if err != nil {
		return "", fmt.Errorf("resolve %s at %s: %w", id, pin, err)
	}
	if strings.TrimSpace(resolution.CurrentDIDKey) == "" {
		return "", fmt.Errorf("%s has no current key at %s", id, pin)
	}
	return resolution.CurrentDIDKey, nil
}
