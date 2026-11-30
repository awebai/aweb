package standinghome

import (
	"crypto/ecdh"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/awebai/aw/internal/atomicfile"
)

// x25519PEMType is the PEM block type of a home's X25519 private key file.
const x25519PEMType = "X25519 PRIVATE KEY"

// saveX25519KeyExclusive writes a new X25519 private key at path, mode 0600,
// and never replaces an existing file. The key is synced and linked into
// place, so a crash leaves either no key or the whole key.
func saveX25519KeyExclusive(path string, priv *ecdh.PrivateKey) error {
	if priv == nil {
		return errors.New("missing x25519 private key")
	}
	data := pem.EncodeToMemory(&pem.Block{Type: x25519PEMType, Bytes: priv.Bytes()})
	return atomicfile.Options{Mode: 0o600, ParentMode: 0o700, Exclusive: true}.Write(path, data)
}

// parseX25519Key decodes a private key file read by the home's record reader.
func parseX25519Key(data []byte) (*ecdh.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block in the x25519 private key file")
	}
	if block.Type != x25519PEMType {
		return nil, fmt.Errorf("unexpected PEM type %q in the x25519 private key file", block.Type)
	}
	if len(block.Bytes) != 32 {
		return nil, fmt.Errorf("the x25519 private key has %d bytes, not 32", len(block.Bytes))
	}
	priv, err := ecdh.X25519().NewPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse x25519 private key: %w", err)
	}
	return priv, nil
}
