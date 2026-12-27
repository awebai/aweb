package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// teamOrSeatClient is the client a messaging command acts through: a grant
// seat's grant client, or build's team client for a member home.
func teamOrSeatClient(ctx context.Context, home standinghome.Home, team string, build func(context.Context, standinghome.Home, string, ...localCheck) (*aweb.Client, standinghome.Service, error), checks ...localCheck) (*aweb.Client, standinghome.Service, error) {
	if home.State == standinghome.StateGrantSeat {
		return grantSeatClient(ctx, home, team)
	}
	return build(ctx, home, team, checks...)
}

// grantSeatClient is aw's grant client (cli/go/cmd/aw/id_grant.go:173-240)
// for a standing grant seat: signed by the seat's session key under its
// grant, acting for the grant's subject. Its service and registry are the
// binding mint verified (standinghome.LoadGrantSeat); senders are verified
// as the resident verifies them, at that pinned registry.
func grantSeatClient(ctx context.Context, home standinghome.Home, team string) (*aweb.Client, standinghome.Service, error) {
	c, seat, err := grantSeat(ctx, home, team)
	return c, seat.Service, err
}

// grantSeat is grantSeatClient with the seat it was built from.
func grantSeat(ctx context.Context, home standinghome.Home, team string) (*aweb.Client, standinghome.GrantSeat, error) {
	seat, err := standinghome.LoadGrantSeat(home, team)
	if err != nil {
		return nil, standinghome.GrantSeat{}, err
	}
	c, err := seatClientOf(ctx, seat, userTrust{})
	return c, seat, err
}

// trustStore is where a client's trust pins and registry heads are kept.
type trustStore interface {
	// load gives a copy of the store and the name that persist takes.
	load() (*awid.PinStore, string, error)
	// persist applies one client's change, from expected to desired.
	persist(name string, expectedYAML, desiredYAML []byte) error
}

// userTrust is the trust database of the user the client runs as.
type userTrust struct{}

func (userTrust) load() (*awid.PinStore, string, error) { return loadTrustPins() }

func (userTrust) persist(path string, expectedYAML, desiredYAML []byte) error {
	return compareAndSetPinStore(path, expectedYAML, desiredYAML)
}

// seatOfPerson reports whether the seat's grant is a person's: the seat then
// reads as that person.
func seatOfPerson(seat standinghome.GrantSeat) bool {
	return strings.TrimSpace(seat.Grant.Subject.Kind) == awconfig.GrantSubjectHuman
}

// seatReadsOnly reports whether the seat reads for a person and names no
// custody that signs as them.
func seatReadsOnly(seat standinghome.GrantSeat) bool {
	return seatOfPerson(seat) && strings.TrimSpace(seat.Grant.Custody.SocketPath) == ""
}

// codeSendNeedsOwnClient is the code of a message that a person's reading seat
// does not send: the seat holds no key of the person, so nothing is sent, and
// the person sends from their own client (docs/mail-and-chat.md, "The same
// copy from a service").
const codeSendNeedsOwnClient = "send_needs_own_client"

var errReadingSeat = refuse(codeSendNeedsOwnClient, "this seat reads for a person and holds no key of theirs, so nothing was sent; send from your own client")

// readingSeat is the message signer of a person's seat that names no custody.
// The client asks its signer for every mail and chat message before it posts
// one (awid.Client.signEnvelope), so no command sends as the person from such
// a seat: without this signer the client would post the message unsigned.
type readingSeat struct{}

func (readingSeat) SignPlainMessage(context.Context, *awid.PlainMessageSignRequest) (*awid.PlainMessageSignResponse, error) {
	return nil, errReadingSeat
}

// seatClientOf is the grant client of a loaded seat, which keeps what it
// learns of senders in trust.
func seatClientOf(ctx context.Context, seat standinghome.GrantSeat, trust trustStore) (*aweb.Client, error) {
	grant := seat.Grant
	if err := checkGrantExpiry(grant.ExpiresAt, time.Now()); err != nil {
		// The check's error is its code (grant_expired or
		// grant_freshness_unavailable), which --json reports as the code.
		code := err.Error()
		return nil, &seatGrantError{grantID: grant.GrantID, err: withErrorCode(code, fmt.Errorf("identity grant %s: %w (expires_at=%s)", grant.GrantID, err, grant.ExpiresAt))}
	}
	pins, pinPath, err := trust.load()
	if err != nil {
		return nil, err
	}
	c, err := aweb.NewWithGrant(seat.Service.Base, seat.SessionKey, strings.TrimSpace(grant.GrantID))
	if err != nil {
		return nil, err
	}
	subject := grant.Subject
	stableID, address := strings.TrimSpace(subject.DIDAW), strings.TrimSpace(subject.Address)
	if stableID == "" {
		// Only an identity with a permanent ID has an address (docs/identity.md).
		address = ""
	}
	c.SetGrantSubject(seat.Service.Team, stableID, strings.TrimSpace(subject.DIDKey), address, strings.TrimSpace(subject.Alias))
	if socket := strings.TrimSpace(grant.Custody.SocketPath); socket != "" {
		custody := &awid.UnixCustodyClient{SocketPath: socket}
		if grant.ExpiresAt == "never" {
			// Custody status is a short local authority probe, not an API request.
			probe, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			ops, err := custody.Ops(probe)
			if err != nil {
				return nil, fmt.Errorf("never-grant custody status: %w", err)
			}
			if err := requireNeverGrantCustody(ops); err != nil {
				return nil, err
			}
		}
		c.SetPlainMessageSigner(custody)
	} else if seatReadsOnly(seat) {
		c.SetPlainMessageSigner(readingSeat{})
	}
	c.SetAddress(address)
	// A grant subject signs no E2EE sender address of its own, as in aw.
	c.SetE2EESenderAddress("")
	if stableID != "" {
		c.SetStableID(stableID)
	}
	c.SetRequireRecipientBindingForDirectAddresses(stableID != "")
	if err := configureSenderResolution(c, pins, pinPath, seat.Service, address); err != nil {
		return nil, err
	}
	c.SetPinStorePersister(trust.persist)
	return c, nil
}

// seatGrantError is a grant that the client itself found ended, or could not
// read the end of.
type seatGrantError struct {
	grantID string
	err     error
}

func (e *seatGrantError) Error() string { return e.err.Error() }
func (e *seatGrantError) Unwrap() error { return e.err }

// checkGrantExpiry is aw's (cli/go/cmd/aw/id_grant.go:76-89): never is an
// explicit duration, not a malformed timestamp or missing freshness.
func checkGrantExpiry(raw string, now time.Time) error {
	if raw == "never" {
		return nil
	}
	expires, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("grant_freshness_unavailable")
	}
	if !now.Before(expires) {
		return fmt.Errorf("grant_expired")
	}
	return nil
}

// requireNeverGrantCustody is aw's (cli/go/cmd/aw/id_grant.go:42-49): a grant
// that never expires needs a custody host that supports it.
func requireNeverGrantCustody(ops []string) error {
	for _, op := range ops {
		if op == "grant_never_ttl.v1" {
			return nil
		}
	}
	return fmt.Errorf("the custody host does not support grant_never_ttl.v1; upgrade and restart the custody service")
}
