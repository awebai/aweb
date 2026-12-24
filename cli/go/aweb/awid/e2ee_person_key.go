package awid

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// PersonKeyCopyVersion is the one version of a person's shared key copy.
const PersonKeyCopyVersion = 1

const personKeyCopyPurpose = "aweb person key copy v1"

// PersonKeyCopy is the copy of one of a person's encryption keys that their
// own client gives a service at granting (docs/identity.md, "A grant held by
// a service"; docs/e2e-messaging-contract.md, "The key a person shares with
// a service"): the 32-byte X25519 private key, sealed to the service's X25519
// key with the HPKE of a message's key wraps, and bound to the person, to the
// key and to the service's key. It carries one derived key and says nothing
// about the person's signing key or their other keys.
type PersonKeyCopy struct {
	Version          int    `json:"v"`
	IdentityStableID string `json:"identity_stable_id"`
	IdentityDID      string `json:"identity_did"`
	EncryptionKeyID  string `json:"encryption_key_id"`
	ServiceKeyID     string `json:"service_key_id"`
	Enc              string `json:"enc"`
	Ciphertext       string `json:"ciphertext"`
}

func personKeyCopyInfo(c *PersonKeyCopy) ([]byte, error) {
	return canonicalJSONBytes(map[string]any{
		"purpose":            personKeyCopyPurpose,
		"identity_stable_id": c.IdentityStableID,
		"identity_did":       c.IdentityDID,
		"encryption_key_id":  c.EncryptionKeyID,
		"service_key_id":     c.ServiceKeyID,
	})
}

// SealPersonKeyCopy seals key, the encryption key that the person stableID
// (current key did) shares, to serviceKey, the service's raw X25519 public
// key.
func SealPersonKeyCopy(key *ecdh.PrivateKey, stableID, did string, serviceKey []byte) (*PersonKeyCopy, error) {
	if key == nil || key.Curve() != ecdh.X25519() {
		return nil, errors.New("the shared key must be an X25519 private key")
	}
	stableID, did = strings.TrimSpace(stableID), strings.TrimSpace(did)
	if !strings.HasPrefix(stableID, "did:aw:") || !strings.HasPrefix(did, "did:key:") {
		return nil, errors.New("the shared key is bound to the person's did:aw and did:key")
	}
	keyID, err := ComputeEncryptionKeyID(key.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	serviceKeyID, err := ComputeEncryptionKeyID(serviceKey)
	if err != nil {
		return nil, fmt.Errorf("the service's key: %w", err)
	}
	out := &PersonKeyCopy{Version: PersonKeyCopyVersion, IdentityStableID: stableID, IdentityDID: did, EncryptionKeyID: keyID, ServiceKeyID: serviceKeyID}
	info, err := personKeyCopyInfo(out)
	if err != nil {
		return nil, err
	}
	enc, ciphertext, err := hpkeBaseSealX25519AES256GCM(serviceKey, info, nil, key.Bytes())
	if err != nil {
		return nil, err
	}
	out.Enc = base64.RawStdEncoding.EncodeToString(enc)
	out.Ciphertext = base64.RawStdEncoding.EncodeToString(ciphertext)
	return out, nil
}

// OpenPersonKeyCopy opens c with the service's private key. The key it
// returns is the one c names: its public half has c's encryption key ID.
func OpenPersonKeyCopy(c *PersonKeyCopy, serviceKey *ecdh.PrivateKey) (*ecdh.PrivateKey, error) {
	if c == nil || c.Version != PersonKeyCopyVersion {
		return nil, errors.New("unsupported person key copy")
	}
	if serviceKey == nil || serviceKey.Curve() != ecdh.X25519() {
		return nil, errors.New("the service's key must be an X25519 private key")
	}
	if id, err := ComputeEncryptionKeyID(serviceKey.PublicKey().Bytes()); err != nil || id != c.ServiceKeyID {
		return nil, errors.New("the person key copy is sealed to another service key")
	}
	enc, err := base64.RawStdEncoding.DecodeString(c.Enc)
	if err != nil {
		return nil, errors.New("invalid person key copy")
	}
	ciphertext, err := base64.RawStdEncoding.DecodeString(c.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid person key copy")
	}
	info, err := personKeyCopyInfo(c)
	if err != nil {
		return nil, err
	}
	raw, err := hpkeBaseOpenX25519AES256GCM(serviceKey, enc, info, nil, ciphertext)
	if err != nil {
		return nil, errors.New("the person key copy does not open")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("the person key copy holds no X25519 key")
	}
	if id, err := ComputeEncryptionKeyID(key.PublicKey().Bytes()); err != nil || id != c.EncryptionKeyID {
		return nil, errors.New("the person key copy holds another key than it names")
	}
	return key, nil
}
