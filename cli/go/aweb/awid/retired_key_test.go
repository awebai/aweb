package awid

import (
	"context"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// The retired-key rule answers every case of the public vector, over the real
// signed logs it carries (docs/vectors/registry-rotation-v1.json, aweb-aeif).
func TestRetiredKeyRuleAnswersTheRotationVectors(t *testing.T) {
	var vector struct {
		Logs map[string]struct {
			DIDAW   string           `json:"did_aw"`
			Entries []DidKeyEvidence `json:"entries"`
		} `json:"logs"`
		Cases []struct {
			Name           string `json:"name"`
			Log            string `json:"log"`
			SigningDIDKey  string `json:"signing_did_key"`
			RowCreatedAt   string `json:"row_created_at"`
			ExpectedStatus string `json:"expected_status"`
		} `json:"cases"`
	}
	loadFederationVector(t, "registry-rotation-v1.json", &vector)
	if len(vector.Cases) == 0 {
		t.Fatal("the vector has no cases")
	}
	for _, c := range vector.Cases {
		t.Run(c.Name, func(t *testing.T) {
			log, ok := vector.Logs[c.Log]
			if !ok {
				t.Fatalf("no log %q", c.Log)
			}
			_, chainErr := VerifyDidLogEntries(log.DIDAW, log.Entries, time.Now())
			if refused := chainErr != nil; refused != (c.Log == "replaced") {
				t.Fatalf("log %q verification: %v", c.Log, chainErr)
			}
			// The rule alone gives the answer, whatever the log verifier
			// accepts as an entry.
			got := IdentityMismatch
			if retiredKeyHeldAt(log.Entries, c.SigningDIDKey, c.RowCreatedAt) {
				got = Verified
			}
			if string(got) != c.ExpectedStatus {
				t.Fatalf("status %s, want %s", got, c.ExpectedStatus)
			}
		})
	}
}

// Mail signed by a retired key reads the pin store and never writes it: a pin
// holding the address for the same identity under its newer key is no
// mismatch, and one holding it for another identity still is (aweb-aeif).
func TestRetiredKeyMailNeverMovesAPin(t *testing.T) {
	const address, stableID, newerKey = "acme.com/pat", "did:aw:pat", "did:key:z6MkNewer"
	for name, c := range map[string]struct {
		pinned string
		meta   agentMeta
		want   VerificationStatus
	}{
		"no pin":                             {"", agentMeta{}, Verified},
		"same identity under a newer key":    {stableID, agentMeta{}, Verified},
		"custodial sender":                   {stableID, agentMeta{Custody: CustodyCustodial}, VerifiedCustodial},
		"another identity holds the address": {"did:aw:other", agentMeta{}, IdentityMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			pins := NewPinStore()
			if c.pinned != "" {
				pins.StorePin(c.pinned, address, "", "")
				pins.Pins[c.pinned].StableID = c.pinned
				pins.Pins[c.pinned].DIDKey = newerKey
				pins.Pins[c.pinned].LastSeen = "2026-01-01T00:00:00Z"
			}
			before := map[string]Pin{}
			for key, pin := range pins.Pins {
				before[key] = *pin
			}
			client := &Client{}
			client.SetPinStore(pins, "")
			if got := client.unwrittenSenderStatus(Verified, address, stableID, true, &c.meta, nil); got != c.want {
				t.Fatalf("status %s, want %s", got, c.want)
			}
			after := map[string]Pin{}
			for key, pin := range pins.Pins {
				after[key] = *pin
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("the pin store changed: %+v, was %+v", after, before)
			}
		})
	}
}

// A log that cannot be read leaves the row verification_stale, never
// verified and never a mismatch: nothing answers at the registry's address.
func TestRetiredKeyMailIsStaleWhenTheLogCannotBeRead(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	registryURL := "http://" + listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	resolver := NewRegistryResolver(&http.Client{Timeout: 5 * time.Second}, nil)
	if err := resolver.TrustRegistryOrigin(registryURL); err != nil {
		t.Fatal(err)
	}
	const stableID, current, retired = "did:aw:pat", "did:key:z6MkCurrent", "did:key:z6MkRetired"
	if got := resolver.retiredKeyStatus(context.Background(), registryURL, stableID, current, retired, "2026-03-09T10:00:00+00:00"); got != VerificationStale {
		t.Fatalf("status %s, want %s", got, VerificationStale)
	}
	// With no receipt time the log is not asked, and the row is a mismatch.
	if got := resolver.retiredKeyStatus(context.Background(), registryURL, stableID, current, retired, ""); got != IdentityMismatch {
		t.Fatalf("status %s with no receipt time, want %s", got, IdentityMismatch)
	}
}
