package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// issuerSelection names who issues in the ID-child exchange: the selected
// standing home's own identity; with --human, a self-held person on this
// machine; or, with --as-root, the namespace root whose controller the
// selected home holds.
type issuerSelection struct {
	Home   standinghome.Home
	Person *personSelection
	Root   *rootSelection
}

// rootSelection is aw's --as-root --domain D selector (cmd/aw/id_child.go:
// 89-103), on the home that holds D's controller, with the terminal at which
// the root confirms a person's fingerprint. Registry is aw's --registry: it
// must name the controller's pinned registry.
type rootSelection struct {
	Domain   string
	Registry string
	Terminal func() error
	Confirm  awid.ConfirmPrompt
	Show     io.Writer
}

// personSelection is aw's --human DID --human-domain D selector, with the
// person's keychain and terminal.
type personSelection struct {
	ID     string
	Domain string
	// Address is the email they signed in with, where a service holds their
	// account.
	Address  string
	Keychain awid.HumanKeyStore
	Prompt   awid.PassphrasePrompt
	Terminal func() error
	Confirm  awid.ConfirmPrompt
	Show     io.Writer
	retained *personlocal.Selection
	// endsItself is set by a command that handles the signals that end it: a
	// mail session of this person then ends no process at a signal
	// (humanSigningSession.watchSignals), and the command closes it.
	endsItself bool
}

// childIssuer is aw's issuer (cmd/aw/id_child.go:155-288) for the three
// issuers this client carries: an agent on the standing home, which issues
// only under its own installed chain; a self-held person, who signs through
// their keychain at a terminal; and the namespace root, which signs with the
// controller its home holds. Every write runs under lock and first checks
// unchanged, so nothing is written for, or signed by, an issuer other than
// the one selected.
type childIssuer struct {
	id          string
	parent      map[string]any
	parentChain []any
	domain      string
	pin         string
	resolver    awid.TXTResolver
	invitations awconfig.IDInvitationFileStore
	issuance    awconfig.IDIssuanceFileStore
	// evidence is the current chain evidence for issuing the child with
	// this ID and key, read from the issuer's pin without the lock. An agent
	// or a person presents its own chain; the root's status is read for the
	// child, since the namespace's open epoch decides the issuing key.
	evidence  func(ctx context.Context, childID, childKey string) (*awid.IDChainEvidence, error)
	signer    func(description string) awid.IDCertificateSigner
	lock      func(write func() error) error
	unchanged func() error
	person    *personSelection
	root      *rootSelection
	close     func()
}

func selectChildIssuer(ctx context.Context, sel issuerSelection, resolver awid.TXTResolver) (*childIssuer, error) {
	switch {
	case sel.Root != nil && sel.Person != nil:
		return nil, usage("--as-root and --human name different issuers; choose one")
	case sel.Root != nil:
		return selectRootIssuer(sel.Home, sel.Root, resolver)
	case sel.Person != nil:
		return selectPersonIssuer(ctx, sel.Person, resolver)
	}
	return selectAgentIssuer(sel.Home, resolver)
}

// selectRootIssuer is aw's root issuer (cmd/aw/id_create_parent.go:117-165,
// id_child.go:163-188) on the home that holds the namespace's controller, as
// team create holds it (docs/design/aweb-cli.md §3.1): the controller key
// and its pinned registry are read from the home, and, when a resolver is
// given, the namespace's record must name them before anything is written.
// The root's invitations and issuance log are beside its key, and each write
// runs under the home lock after checking the home still holds the
// controller and pin selected.
func selectRootIssuer(home standinghome.Home, root *rootSelection, resolver awid.TXTResolver) (*childIssuer, error) {
	domain, err := normalizeNamespaceDomain(root.Domain)
	if err != nil {
		return nil, usage("%v", err)
	}
	key, err := standinghome.LoadControllerKey(home.Root, domain)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refuse("controller_key_missing", "this home holds no controller for %s; run `aweb --identity-home %s id namespace prepare-controller --domain %s` and publish its record first", domain, home.Root, domain)
	}
	if err != nil {
		return nil, refuse("controller_key_missing", "read the controller for %s: %v", domain, err)
	}
	controllerDID := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	pin, err := idCreatePin(home, domain, root.Registry)
	if err != nil {
		return nil, err
	}
	invitations, err := standinghome.ControllerInvitationsDir(home.Root, domain)
	if err != nil {
		return nil, err
	}
	issuance, err := standinghome.ControllerIssuanceDir(home.Root, domain)
	if err != nil {
		return nil, err
	}
	checkRecord := func(ctx context.Context) error {
		if err := verifyIDCreateRecord(ctx, resolver, domain, controllerDID, pin); err != nil {
			return fmt.Errorf("the _awid record for %s does not name this home's controller and pin: %w; nothing was written or signed", domain, err)
		}
		return nil
	}
	if resolver != nil {
		if err := checkRecord(context.Background()); err != nil {
			return nil, err
		}
	}
	binding := controllerBinding{home: home, domain: domain, registry: root.Registry, controllerDID: controllerDID, pin: pin, operation: "the root's issue"}
	return &childIssuer{
		id:          domain,
		parent:      map[string]any{"kind": "namespace", "id": domain},
		domain:      domain,
		pin:         pin,
		resolver:    resolver,
		invitations: awconfig.IDInvitationFileStore{Dir: invitations},
		issuance:    awconfig.IDIssuanceFileStore{Dir: issuance},
		// The record is read again after any wait, here just before the
		// signature, and the home's binding under the lock that signs.
		evidence: func(ctx context.Context, childID, childKey string) (*awid.IDChainEvidence, error) {
			if err := checkRecord(ctx); err != nil {
				return nil, err
			}
			status, err := pinnedStatus(ctx, resolver, domain, pin)
			if err != nil {
				return nil, err
			}
			// A local agent's did:key is never submitted: the root's
			// evidence for it is the namespace's alone, the request with
			// no registered ID (docs/id-certificates.md §4).
			if strings.HasPrefix(childID, "did:key:") {
				return status.NamespaceEvidence(ctx, domain), nil
			}
			return status.IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: childID, DIDKey: childKey}, domain), nil
		},
		signer:    func(string) awid.IDCertificateSigner { return awid.KeySigner(key) },
		lock:      func(write func() error) error { return withHomeLock(home, write) },
		unchanged: binding.recheck,
		root:      root,
		close:     func() {},
	}, nil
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
	issuer.evidence = func(ctx context.Context, _, _ string) (*awid.IDChainEvidence, error) {
		// Issuing a child creates authority: live. What it reads is left
		// for the ordinary reads of this home's other processes.
		status, err := sharedStatus(ctx, resolver, issuer.domain, issuer.pin, home.Root, seatStatusLiveKept)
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
// signer. A person the retained selection names exactly signs through that
// selected custody, a hosted sign-in or a founder's original; any other
// person signs through their keychain, unlocked at the first signature
// (personCustody). Status comes from the record's registry through
// registrysel, as every standing read does. The issuer lock is aw's, beside
// the person's invitations (cmd/aw/id_child.go:696-708).
func selectPersonIssuer(ctx context.Context, p *personSelection, resolver awid.TXTResolver) (*childIssuer, error) {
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
	custody := &personCustody{}
	named, err := selectionNames(id, domain)
	if err != nil {
		return nil, err
	}
	if named {
		if custody, err = openPersonCustody(ctx, p); err != nil {
			return nil, err
		}
	}
	session, err := custody.session(p, selected)
	if err != nil {
		custody.close()
		return nil, err
	}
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
		close: func() {
			session.close()
			custody.close()
		},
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
	issuer.evidence = func(ctx context.Context, _, _ string) (*awid.IDChainEvidence, error) {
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
	return func(write func() error) error { return personmembership.Lock(dir, write) }
}

type humanParent struct {
	record *awconfig.HumanRecord
	dir    string
	chain  map[string]any
}

// loadHumanParent is aw's (cmd/aw/id_create_parent.go:53-76): a registered
// person on this machine, with an installed chain, which is a human's.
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
	installed, err := awid.IDChainFromBundle(chain.Bundle)
	if err != nil {
		return nil, err
	}
	if installed.Leaf().Kind() != awid.IDCertificateKindHuman {
		return nil, fmt.Errorf("human %s's chain is not a human's", id)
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

// seatStatusUse is how a read of a seat's identity status uses this
// process's shared status cache (awid.IDStatusShare). A call site names one:
// nothing shares by default.
type seatStatusUse int

const (
	// seatStatusOrdinary is a read on a per-request authority path
	// (docs/id-certificates.md §4, R-1): an entry of the share aged 60
	// seconds or less serves it.
	seatStatusOrdinary seatStatusUse = iota
	// seatStatusReadOnly is the ordinary read of a command that writes
	// nothing: it is served as an ordinary read is, and what it reads at
	// the registry itself is left in no file.
	seatStatusReadOnly
	// seatStatusLive is the read of a decision that creates authority: it
	// reuses no entry, and leaves what it reads in no file.
	seatStatusLive
	// seatStatusLiveKept is seatStatusLive in a step of a machine's start,
	// which leaves what it read for the ordinary reads of the steps after it.
	seatStatusLiveKept
)

// sharedStatus is pinnedStatus whose answers are shared as use says: within
// this process, and with the other processes of the machine whose standing
// identity home is home, through that home's private status directory. A
// home that is not a standing home shares within the process alone.
func sharedStatus(ctx context.Context, resolver awid.TXTResolver, domain, pin, home string, use seatStatusUse) (*awid.IDStatusClient, error) {
	client, err := registrysel.Client(resolver, pin)
	if err != nil {
		return nil, err
	}
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return nil, err
	}
	status := idexchange.StatusFor(client, domain, authority)
	status.Share = statusShare(authority, home, use)
	return status, nil
}

// statusShare is the share of the status read at authority's registry by a
// process of the machine whose standing identity home is home.
func statusShare(authority awid.DomainAuthority, home string, use seatStatusUse) *awid.IDStatusShare {
	share := &awid.IDStatusShare{Origin: authority.RegistryURL, Authority: authority, Live: use == seatStatusLive || use == seatStatusLiveKept, LeaveNothing: use == seatStatusReadOnly || use == seatStatusLive}
	if standing, err := standinghome.Resolve("", &home); err == nil && standing.State == standinghome.StateStanding {
		share.Dir = filepath.Join(standing.Root, standinghome.IDStatusDir)
	}
	return share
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
