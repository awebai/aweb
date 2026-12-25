package awid

import (
	"context"
	"testing"
)

// registryNaming is a registry in which every address belongs to one key and,
// when set, one stable identity.
type registryNaming struct {
	did      string
	stableID string
}

func (r registryNaming) Resolve(_ context.Context, address string) (*ResolvedIdentity, error) {
	return &ResolvedIdentity{
		DID: r.did, StableID: r.stableID, Address: address,
		Custody: CustodySelf, IdentityScope: IdentityModeGlobal, ResolvedVia: "registry",
	}, nil
}

// registryByAddress is a registry that names a key for each address it holds
// and answers that any other address does not exist.
type registryByAddress map[string]string

func (r registryByAddress) Resolve(_ context.Context, address string) (*ResolvedIdentity, error) {
	did, ok := r[address]
	if !ok {
		return nil, &RegistryError{StatusCode: 404, Detail: "address not found"}
	}
	return &ResolvedIdentity{
		DID: did, Address: address,
		Custody: CustodySelf, IdentityScope: IdentityModeGlobal, ResolvedVia: "registry",
	}, nil
}

// inboxByPin reads the test service's inbox and gives each message, taken as
// signed, the status of its sender's address and pin alone.
func inboxByPin(t *testing.T, c *Client) (*InboxResponse, error) {
	t.Helper()
	var out InboxResponse
	if err := c.Get(context.Background(), "/v1/messages/inbox", &out); err != nil {
		return nil, err
	}
	for i := range out.Messages {
		m := &out.Messages[i]
		m.VerificationStatus, m.IsContact = c.NormalizeSenderTrust(context.Background(), Verified, firstNonEmpty(m.FromAddress, m.FromAlias),
			m.FromDID, m.FromStableID, m.RotationAnnouncement, m.ReplacementAnnouncement, m.IsContact)
	}
	return &out, nil
}

// memberRow is the service's row for an active member with no permanent ID.
func memberRow(teamID, alias, did string) *SenderMembership {
	return &SenderMembership{TeamID: teamID, State: "active", MemberDIDKey: did, MemberAlias: alias}
}
