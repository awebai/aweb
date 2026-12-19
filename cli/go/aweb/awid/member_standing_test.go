package awid

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

func TestMemberStandingVerifiesExactClaimsAndExclusiveExpiry(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	fingerprint := strings.Repeat("a", 64)
	member := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	registryKey := member
	sign := func(claims map[string]any) []byte {
		t.Helper()
		canonical, err := CanonicalJSONValue(claims)
		if err != nil {
			t.Fatal(err)
		}
		signed := map[string]any{}
		for name, value := range claims {
			signed[name] = value
		}
		signed["signature"] = signaturewire.SignURL(key, []byte("aweb.member-standing/1\n"+canonical))
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	claims := map[string]any{"certificate_sha256": fingerprint, "member_did_key": member, "issuer": "https://registry.example", "cut": "0", "handle": "AAAAAAAAAAAAAAAAAAAAAA", "expires_at": now.Add(30 * time.Minute).Format("2006-01-02T15:04:05Z")}
	raw := sign(claims)
	expiry, err := VerifyMemberStanding(raw, "https://registry.example", registryKey, fingerprint, member, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMemberStanding(raw, "https://registry.example", registryKey, fingerprint, member, expiry); err == nil {
		t.Fatal("accepted at exclusive expiry")
	}
	for _, change := range []struct {
		name  string
		value any
	}{
		{"issuer", "https://other.example"}, {"certificate_sha256", strings.Repeat("b", 64)}, {"member_did_key", "did:key:other"},
		{"cut", "01"}, {"cut", "9223372036854775808"}, {"handle", "AAAAAAAAAAAAAAAAAAAAAA=="}, {"expires_at", now.Format("2006-01-02T15:04:05Z")},
		{"expires_at", now.Add(time.Minute).Format("2006-01-02T15:04:05.000Z")}, {"extra", "claim"},
	} {
		t.Run(change.name+"/"+stringValue(change.value), func(t *testing.T) {
			changed := map[string]any{}
			for name, value := range claims {
				changed[name] = value
			}
			changed[change.name] = change.value
			if _, err := VerifyMemberStanding(sign(changed), "https://registry.example", registryKey, fingerprint, member, now); err == nil {
				t.Fatal("accepted invalid statement")
			}
		})
	}
	var tampered map[string]any
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatal(err)
	}
	tampered["cut"] = "1"
	altered, _ := json.Marshal(tampered)
	if _, err := VerifyMemberStanding(altered, "https://registry.example", registryKey, fingerprint, member, now); err == nil {
		t.Fatal("accepted altered signed claims")
	}
	duplicated := append([]byte(`{"cut":"1",`), raw[1:]...)
	if _, err := VerifyMemberStanding(duplicated, "https://registry.example", registryKey, fingerprint, member, now); err == nil {
		t.Fatal("accepted duplicate claim")
	}
}

func stringValue(value any) string { raw, _ := json.Marshal(value); return string(raw) }
