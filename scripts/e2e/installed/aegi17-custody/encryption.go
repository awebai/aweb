package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	aw "github.com/awebai/aw"
	"github.com/awebai/aw/awconfig"
	nativeawconfig "github.com/awebai/aw/aweb/awconfig"
	nativeawid "github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/awid"
)

// serveEncryption gives aw's own handlers of encrypted messages what they ask
// the service and the registry: the stored message, which they compare with the
// one they are handed, and the key of a recipient.
func (b residentBinding) serveEncryption(custody *custodyService) error {
	_, resident, err := b.read()
	if err != nil {
		return err
	}
	resolver, err := privateStandingResolver()
	if err != nil {
		return err
	}
	stored, err := aw.New(b.Base)
	if err != nil {
		return err
	}
	stored.SetHTTPClient(&http.Client{Transport: residentReads{b}})
	custody.readStoredEnvelope = func(ctx context.Context, kind, messageID, conversationID string) (*awid.E2EEMessageEnvelope, error) {
		return custody.storedE2EEEnvelopeViaClient(ctx, stored, kind, messageID, conversationID)
	}
	custody.readStoredMailReply = func(ctx context.Context, messageID string) (*awid.InboxMessage, error) {
		return custody.storedMailReplyViaClient(ctx, stored, messageID)
	}

	// The registries are the ones that the resident's home is pinned to, as for
	// its own messages (cmd/aweb pinnedRegistryResolver).
	registry := awid.NewRegistryResolver(nil, resolver)
	for _, origin := range []string{resident.IdentityRegistry, resident.Registry} {
		if err := registry.TrustRegistryOrigin(origin); err != nil {
			return err
		}
	}
	domain, _, _ := awconfig.CutIdentityAddress(b.Address)
	if err := registry.SetIdentityRegistryURL(resident.IdentityRegistry, domain); err != nil {
		return err
	}
	registry.TeamReadSigningKey = resident.SigningKey
	custody.resolveRecipient = registry.Resolve
	// An agent without a key is offered neither operation.
	_ = custody.reloadActiveE2EEKey()
	return nil
}

// residentReads sends the reads of aw's client as aweb's client of the
// resident, which presents the member's standing.
type residentReads struct{ binding residentBinding }

func (r residentReads) RoundTrip(req *http.Request) (*http.Response, error) {
	path, inside := strings.CutPrefix(req.URL.String(), strings.TrimSuffix(r.binding.Base, "/"))
	if req.Method != http.MethodGet || !inside {
		return nil, fmt.Errorf("resident custody reads only its own service, not %s %s", req.Method, req.URL)
	}
	client, err := r.binding.client(req.Context())
	if err != nil {
		return nil, err
	}
	var body json.RawMessage
	if err := client.Get(req.Context(), path, &body); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req}, nil
}

// keepEncryptionKey renews the resident's encryption key before it ends, as
// aw's custody does each hour: nobody else may run a command from this home for
// months, and without it nobody can write to the agent encrypted any more.
func (b residentBinding) keepEncryptionKey(ctx context.Context) {
	for {
		next := time.Hour
		if err := b.renewEncryptionKey(ctx); errors.Is(err, nativeawconfig.ErrLockUnavailable) {
			next = time.Minute // Somebody wrote to the home: nothing was tried.
		} else if err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "resident custody: the encryption key could not be renewed, and is tried again in an hour: %v\n", err)
		}
		wait := time.NewTimer(next)
		select {
		case <-ctx.Done():
			wait.Stop()
			return
		case <-wait.C:
		}
	}
}

func (b residentBinding) renewEncryptionKey(ctx context.Context) error {
	home, resident, err := b.read()
	if err != nil {
		return err
	}
	_, err = renewEncryptionKeyOf(home, resident.SigningKey, b.DID, b.StableID, false, func(assertion *nativeawid.EncryptionKeyAssertion) error {
		registry := nativeawid.NewAWIDRegistryClient(nil, nil)
		if err := registry.Resolver.TrustRegistryOrigin(resident.IdentityRegistry); err != nil {
			return err
		}
		if err := registry.PublishEncryptionKey(ctx, resident.IdentityRegistry, b.StableID, assertion); err != nil {
			return fmt.Errorf("publish encryption key to awid: %w", err)
		}
		client, err := b.client(ctx)
		if err != nil {
			return err
		}
		if _, err := client.Client.PublishMyEncryptionKey(ctx, assertion); err != nil {
			return fmt.Errorf("publish encryption key to aweb service: %w", err)
		}
		return nil
	})
	return err
}

// aw's handler renews the key before it encrypts. Here keepEncryptionKey does,
// two weeks before the end.
func maybeRenewIdentityEncryptionAssertion(context.Context, string, encryptionKeyIdentityHomeIntent, io.Writer) {
}

// renewIdentityEncryptionAssertion serves aw's own commands, which this program
// does not have.
func renewIdentityEncryptionAssertion(context.Context, string, encryptionKeyIdentityHomeIntent) error {
	return fmt.Errorf("resident custody renews its key itself")
}
