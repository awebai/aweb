package awid

import (
	"context"
	"strings"
	"testing"
)

// An alias reissued to a new keypair leaves the previous holder's binding in the
// store, and the next holder is then reported as an identity mismatch on every
// message it sends (aweb-aava). These fixtures all reuse a name ALREADY PINNED to
// the previous holder's key: a fresh unused alias cannot fail for the right
// reason, because it has no previous holder to be confused with.
//
// The three cases separate disagreement from pinned-ness, which is the precision
// the defect is easy to lose. A pin that AGREES verifies (case 2), so "pinned"
// is not the discriminator; only a pin that DISAGREES with the key the sender
// presents flags the message.
const (
	reuseAddress       = "default:acme.com/reissued"
	previousHolderKey  = "did:key:zPreviousHolder"
	currentHolderKey   = "did:key:zCurrentHolder"
	previousHolderStID = "did:aw:previousHolderStableID"
	currentHolderStID  = "did:aw:currentHolderStableID"
)

// A global alias whose pin names the previous holder flags the current holder.
// This is the defect's mechanism stated positively: the pin is doing its job,
// and an alias reissue is one principal taking over an address from another.
func TestAliasReuseDisagreeingPinFlagsGlobalSender(t *testing.T) {
	c, err := New("http://example")
	if err != nil {
		t.Fatal(err)
	}
	pins := NewPinStore()
	pins.StorePin(previousHolderStID, reuseAddress, "", "")
	c.SetPinStore(pins, "")
	c.SetResolver(&localFreshResolver{
		cached: &ResolvedIdentity{DID: currentHolderKey, IdentityScope: IdentityModeGlobal, Custody: CustodySelf},
		fresh:  &ResolvedIdentity{DID: currentHolderKey, IdentityScope: IdentityModeGlobal, Custody: CustodySelf},
	})

	status, _ := c.NormalizeSenderTrust(context.Background(), Verified, reuseAddress,
		currentHolderKey, currentHolderStID, nil, nil, nil)

	if status != IdentityMismatch {
		t.Fatalf("status=%q, want %q: a pin naming the previous holder must flag the current one",
			status, IdentityMismatch)
	}
}

// The same address, the same pinned-ness, and the pin AGREES with the presented
// identity: verified. Without this case a reader can conclude that removing the
// pin is the fix, which the measured evidence contradicts.
func TestAliasReuseAgreeingPinVerifiesGlobalSender(t *testing.T) {
	c, err := New("http://example")
	if err != nil {
		t.Fatal(err)
	}
	pins := NewPinStore()
	pins.StorePin(currentHolderStID, reuseAddress, "", "")
	c.SetPinStore(pins, "")
	c.SetResolver(&localFreshResolver{
		cached: &ResolvedIdentity{DID: currentHolderKey, IdentityScope: IdentityModeGlobal, Custody: CustodySelf},
		fresh:  &ResolvedIdentity{DID: currentHolderKey, IdentityScope: IdentityModeGlobal, Custody: CustodySelf},
	})

	status, _ := c.NormalizeSenderTrust(context.Background(), Verified, reuseAddress,
		currentHolderKey, currentHolderStID, nil, nil, nil)

	if status != Verified {
		t.Fatalf("status=%q, want %q: an agreeing pin must not flag the sender", status, Verified)
	}
}

// The next holder of a member's name does not inherit the previous holder's
// key: a local sender is read by their member row, and no pin under the name
// or at an address of that form is read, moved or written.
func TestALocalSenderIsReadByTheirMemberRowAndNoPin(t *testing.T) {
	for _, label := range []string{reuseAddress, "acme.com/kestrel"} {
		c, err := New("http://example")
		if err != nil {
			t.Fatal(err)
		}
		pins := NewPinStore()
		pins.StorePin(previousHolderStID, label, "", "")
		c.SetPinStore(pins, "")
		name := label[strings.LastIndex(label, "/")+1:]
		for did, want := range map[string]VerificationStatus{currentHolderKey: Verified, previousHolderKey: IdentityMismatch} {
			if got, _ := c.NormalizeReceivedSender(context.Background(), Verified, ReceivedSender{Address: label, Alias: name, DID: did,
				Membership: memberRow("default:acme.com", name, currentHolderKey)}); got != want {
				t.Errorf("%s signed by %s: %s, want %s", label, did, got, want)
			}
		}
		if len(pins.Pins) != 1 || pins.Addresses[label] != previousHolderStID {
			t.Errorf("the pin at %s changed: %+v", label, pins)
		}
	}
}
