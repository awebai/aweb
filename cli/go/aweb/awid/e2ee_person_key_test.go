package awid

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// The vectors of docs/e2e-messaging-contract.md, "A person's own encryption
// keys" and "The key a person shares with a service": the signing seed is
// the bytes 0x00..0x1f, the service's X25519 private key the bytes
// 0x40..0x5f.
func personKeyVector(t *testing.T) (ed25519.PrivateKey, *ecdh.PrivateKey) {
	t.Helper()
	seed, service := make([]byte, 32), make([]byte, 32)
	for i := range seed {
		seed[i], service[i] = byte(i), byte(0x40+i)
	}
	key, err := ecdh.X25519().NewPrivateKey(service)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed), key
}

func TestDerivePersonEncryptionKeyVector(t *testing.T) {
	signing, _ := personKeyVector(t)
	for counter, want := range []struct{ private, public, id string }{
		{"a7b6727cd6274686ea8bff4ce6cfca5d27adfdf8e342328f0e21b8e0284a3ba5", "izywpoaTE5EO2RQMzLxx4e1IOFP2QDM/pfxQI9cifWA", "sha256:Nukf9RkG1oCYQjbX4Ur9JfAKzsBlXBVUqCkkcxxAR60"},
		{"f80f126255b8f622b80add72e67a9fadc0383292805e7ff05ae1814673e1da14", "T6wrZCAwpg96eD4RVe6zzCogdxRNf7W6+NEDErM7/QE", "sha256:ZwsfgbyKxCzfKO5o7EYca6622eVpVNquBCSZfkD21V0"},
		{"de46cd0b5442850775ad11bd795cc7f50d9a30c2979cb652db093a7a84b4abec", "9Jw8n8ulX3v7tofd8ggmBEOB7IjU3I2Kb9xGW0bz2DA", "sha256:lJjZfEMtcupg2O7xGZSoP4AER6SuzNgw72TMJiqqyHU"},
	} {
		key, err := DerivePersonEncryptionKey(signing, uint32(counter))
		if err != nil {
			t.Fatal(err)
		}
		id, err := ComputeEncryptionKeyID(key.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(key.Bytes()); got != want.private || base64.RawStdEncoding.EncodeToString(key.PublicKey().Bytes()) != want.public || id != want.id {
			t.Errorf("key %d is %s (%s), want %s (%s)", counter, got, id, want.private, want.id)
		}
	}
	if _, err := DerivePersonEncryptionKey(signing[:32], 0); err == nil {
		t.Error("a key that is no Ed25519 private key derived an encryption key")
	}
}

const personKeyCopyVector = `{"v":1,"identity_stable_id":"did:aw:2CiZ88Jyb5nFcG9cdRhGyp9aJ6G","identity_did":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","encryption_key_id":"sha256:ZwsfgbyKxCzfKO5o7EYca6622eVpVNquBCSZfkD21V0","service_key_id":"sha256:MjWSGnQM6t4I1ZyXrmhEBKfFR8kSZi0zgMffd8zwDhc","enc":"K9Cm9YvxNqZSpVzVpEO15RWM4cgiXxh1Cb8kcJG34Do","ciphertext":"9IhHpsbnVv2gqoCWkZg100m9warZq/suWKO0QcS97FbA98QchbLx5TuALjiv2BHv"}`

// The service opens the copy to the person's key number 1, and to nothing
// when any bound field is another, or with another key.
func TestPersonKeyCopyVector(t *testing.T) {
	signing, service := personKeyVector(t)
	copyOf := func(t *testing.T) *PersonKeyCopy {
		t.Helper()
		var c PersonKeyCopy
		if err := json.Unmarshal([]byte(personKeyCopyVector), &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	shared, err := DerivePersonEncryptionKey(signing, 1)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenPersonKeyCopy(copyOf(t), service)
	if err != nil || !opened.Equal(shared) {
		t.Fatalf("the vector opens to %v, %v; want the person's key number 1", opened, err)
	}
	other, err := DerivePersonEncryptionKey(signing, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPersonKeyCopy(copyOf(t), other); err == nil {
		t.Error("another key than the service's opened the copy")
	}
	for name, change := range map[string]func(*PersonKeyCopy){
		"the person":  func(c *PersonKeyCopy) { c.IdentityStableID = "did:aw:3KXMyCdPfwnfkXsRpivXny6mPjKe" },
		"their key":   func(c *PersonKeyCopy) { c.IdentityDID = "did:key:z6MkpjZThq4iq8p2AFgDsfVDiBfFZ1tJGaThAQ5bYy9z54dr" },
		"the key ID":  func(c *PersonKeyCopy) { c.EncryptionKeyID = "sha256:lJjZfEMtcupg2O7xGZSoP4AER6SuzNgw72TMJiqqyHU" },
		"the version": func(c *PersonKeyCopy) { c.Version = 2 },
	} {
		c := copyOf(t)
		change(c)
		if _, err := OpenPersonKeyCopy(c, service); err == nil {
			t.Errorf("a copy with %s changed opened", name)
		}
	}

	// A copy sealed now opens the same way.
	did := ComputeDIDKey(signing.Public().(ed25519.PublicKey))
	sealed, err := SealPersonKeyCopy(shared, "did:aw:2CiZ88Jyb5nFcG9cdRhGyp9aJ6G", did, service.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if again, err := OpenPersonKeyCopy(sealed, service); err != nil || !again.Equal(shared) {
		t.Fatalf("a sealed copy opens to %v, %v", again, err)
	}
	if _, err := SealPersonKeyCopy(shared, "did:aw:2CiZ88Jyb5nFcG9cdRhGyp9aJ6G", did, service.PublicKey().Bytes()[:31]); err == nil {
		t.Error("a service key of 31 bytes sealed a copy")
	}
}
