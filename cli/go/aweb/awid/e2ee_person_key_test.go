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
	for _, want := range []struct {
		custody             string
		counter             uint32
		private, public, id string
	}{
		{"self", 0, "2eae3bdbcdd5b22b609f161409cd46cf7f91dda41cb005a3c5638e89438fec93", "bMRa/BRtmss9tWtGVPbm2ASwyYLjJbegQizYFJOTYnM", "sha256:A0J1U3cmQQs8v4kl8NCrjYCCkZkSMc+iK60wppEuYEs"},
		{"self", 1, "76f98895dbaa427ce73c53e92bb62531d04aa6189f2f1a86f9664552125245b3", "1y1nr4Punt8d6v/pzLart/UHMD8ygiyPHxUwSkH50zU", "sha256:C6twTOjTmCb5S6AYxRPY4+QdGx0P5jnXTONnl804JW8"},
		{"self", 2, "4575418a5fc9f33815dd26c71f2e55f05f55853f32d9c4dcda98b88b80335d0d", "w7DTqY62utxb6Ah5d4LCV9RbQJ70hZbYdrweoJ7rMzk", "sha256:3b0vvP8if2LHBkAeWUSWmfTGUYldfNLx9yyStQRxIiw"},
		{"hosted_custodial", 0, "bd1b8af3883f8f6ac65946d78815a978af17e867ac8fce9b551600152ed0db06", "zBd9RIJ+gV2tKWYSSi2Ll1amKJj/8yGzxQtRdtf2JXU", "sha256:cjWTxsklkVUdtg1mD+Ph9BQg9lDCQw18ulbhs7+o7q8"},
		{"hosted_custodial", 1, "3d3ede7279aa25c0369b2a9a284c5f2d066978dca695d772ed6f79bbf9e264ba", "cyXl8gb69Bto+GPBe+9K0yQnF8bfWuXDg08v21PzNWc", "sha256:f9UqWkAzD9s71TYeo4rvg1e2Bx86QmQu4gdNTVGjV9c"},
		{"hosted_custodial", 2, "89808b24b0a78d7907dece33016e726507be346314f9dd00147ec562042645f1", "ll5K+xPErdWcNGrPEVgV9KaiLBSdWIp91aSDolUMU0s", "sha256:dwOCYzyilALN3WedthkUQ3ztTyif9Jxd6I5NKHmt5b0"},
	} {
		key, err := DerivePersonEncryptionKey(signing, want.custody, want.counter)
		if err != nil {
			t.Fatal(err)
		}
		id, err := ComputeEncryptionKeyID(key.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(key.Bytes()); got != want.private || base64.RawStdEncoding.EncodeToString(key.PublicKey().Bytes()) != want.public || id != want.id {
			t.Errorf("key %s %d is %s (%s), want %s (%s)", want.custody, want.counter, got, id, want.private, want.id)
		}
	}
	if _, err := DerivePersonEncryptionKey(signing[:32], EncryptionKeyCustodySelf, 0); err == nil {
		t.Error("a key that is no Ed25519 private key derived an encryption key")
	}
	if _, err := DerivePersonEncryptionKey(signing, "", 0); err == nil {
		t.Error("an encryption key was derived with no custody")
	}
}

const personKeyCopyVector = `{"v":1,"identity_stable_id":"did:aw:2CiZ88Jyb5nFcG9cdRhGyp9aJ6G","identity_did":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","encryption_key_id":"sha256:f9UqWkAzD9s71TYeo4rvg1e2Bx86QmQu4gdNTVGjV9c","service_key_id":"sha256:MjWSGnQM6t4I1ZyXrmhEBKfFR8kSZi0zgMffd8zwDhc","enc":"WGn/kRMNkxIJVaA7LXXVwV9QzrxWQDxzDcMSIC/DDjE","ciphertext":"RwNmj/yKMzwn60X304KZsXmG3QaGinWGcctRXA9+I6BTvvOjOoqx1UJRbA/uHEqJ"}`

// The service opens the copy to the person's shared key number 1, and to nothing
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
	shared, err := DerivePersonEncryptionKey(signing, EncryptionKeyCustodyHosted, 1)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenPersonKeyCopy(copyOf(t), service)
	if err != nil || !opened.Equal(shared) {
		t.Fatalf("the vector opens to %v, %v; want the person's shared key number 1", opened, err)
	}
	other, err := DerivePersonEncryptionKey(signing, EncryptionKeyCustodyHosted, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPersonKeyCopy(copyOf(t), other); err == nil {
		t.Error("another key than the service's opened the copy")
	}
	for name, change := range map[string]func(*PersonKeyCopy){
		"the person":  func(c *PersonKeyCopy) { c.IdentityStableID = "did:aw:3KXMyCdPfwnfkXsRpivXny6mPjKe" },
		"their key":   func(c *PersonKeyCopy) { c.IdentityDID = "did:key:z6MkpjZThq4iq8p2AFgDsfVDiBfFZ1tJGaThAQ5bYy9z54dr" },
		"the key ID":  func(c *PersonKeyCopy) { c.EncryptionKeyID = "sha256:dwOCYzyilALN3WedthkUQ3ztTyif9Jxd6I5NKHmt5b0" },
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
