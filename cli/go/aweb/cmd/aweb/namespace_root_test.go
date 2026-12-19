package main

// namespaceRoot is a test-only namespace root for the person's first-human
// exchange (docs/id-certificates.md:1100-1104). It stands in for aw's root
// harness (cli/go/cmd/aw/id_child_test.go:23-62, which drives aw's product
// root issuer) through the library calls that issuer ends in: the root fixes
// a human invitation with the namespace as parent, receives the person's
// request and approves it with its controller key. Root signing is never
// part of this client.

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

type namespaceRoot struct {
	t           *testing.T
	domain      string
	key         ed25519.PrivateKey
	invitations awconfig.IDInvitationFileStore
	issuance    awconfig.IDIssuanceFileStore
}

func newNamespaceRoot(t *testing.T, domain string, key ed25519.PrivateKey) *namespaceRoot {
	t.Helper()
	dir := t.TempDir()
	return &namespaceRoot{t: t, domain: domain, key: key,
		invitations: awconfig.IDInvitationFileStore{Dir: filepath.Join(dir, "invitations")},
		issuance:    awconfig.IDIssuanceFileStore{Dir: filepath.Join(dir, "issuance")}}
}

func (n *namespaceRoot) parent() map[string]any {
	return map[string]any{"kind": "namespace", "id": n.domain}
}

// invite fixes a self-custodial human invitation, as the root's
// `id child invite --kind human` does.
func (n *namespaceRoot) invite() *awid.IDInvitation {
	n.t.Helper()
	id, err := newInvitationID()
	if err != nil {
		n.t.Fatal(err)
	}
	inv := &awid.IDInvitation{InvitationID: id, Mode: awid.IDInvitationSelfCustodial, Parent: n.parent(), Domain: n.domain,
		Kind: "human", Recipient: "the first person", ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
	if err := n.invitations.PutInvitation(inv); err != nil {
		n.t.Fatal(err)
	}
	return inv
}

// receive binds the person's signed request to the root's invitation.
func (n *namespaceRoot) receive(raw []byte) (*awid.IDInvitation, error) {
	return awid.ReceiveIDChildRequest(n.invitations, n.parent(), raw)
}

// approve issues the bound request after the root operator's confirmation at
// a terminal, with current status from evidence.
func (n *namespaceRoot) approve(ctx context.Context, requestID string, evidence *awid.IDChainEvidence) ([]byte, error) {
	approval := awid.IDHumanApproval{Interactive: true, Confirmed: true}
	return awid.ApproveIDChildRequest(n.invitations, n.issuance, requestID, approval, nil, evidence, awid.KeySigner(n.key), time.Now())
}
