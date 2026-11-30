package standinghome

import (
	"crypto/ecdh"
	"encoding/pem"
	"errors"
	"fmt"
)

// x25519PEMType is the PEM block type of a home's X25519 private key file.
const x25519PEMType = "X25519 PRIVATE KEY"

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
