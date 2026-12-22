package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

type frozenRecordTXT struct{ registry string }

func (r frozenRecordTXT) LookupFederationTXT(_ context.Context, name string) (awid.FederationTXTLookup, error) {
	if name != "_awid.frozen.example" {
		return awid.FederationTXTLookup{Outcome: "nxdomain"}, nil
	}
	return awid.FederationTXTLookup{Outcome: "record", Records: []string{
		"awid=v1; controller=did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd; registry=" + r.registry + ";",
	}}, nil
}

// An address whose own _awid record names the frozen registry is refused
// with registry_frozen before any registry request: who named the origin
// does not change it (aweb-cli.md §3).
func TestAnAddressWhoseRecordNamesTheFrozenRegistryIsRefusedBeforeAnyRequest(t *testing.T) {
	// A plain resolver: the refusal is the client's own, set nowhere.
	external := &awid.StrictFederationExternalResolver{TXTResolver: frozenRecordTXT{registry: registrysel.FrozenOrigin}}
	external.HTTPFactory = func(origin string, _ []string, _ int64) (*http.Client, error) {
		t.Errorf("a registry request was prepared for %s", origin)
		return nil, errors.New("no request may be sent")
	}
	resolver := &awid.ChainResolver{External: external}
	_, err := resolver.ResolveRecipient(context.Background(), "frozen.example/alice")
	var frozen *registrysel.FrozenRegistryError
	if !errors.As(err, &frozen) || frozen.DNSName != "_awid.frozen.example" {
		t.Fatalf("err = %v, want a registry_frozen refusal naming _awid.frozen.example", err)
	}
}

// mail send names the refusal by its code.
func TestASendRefusedForAFrozenRegistryIsRegistryFrozen(t *testing.T) {
	err := networkError(&awid.RecipientResolutionError{Target: "frozen.example/alice", MessageType: "mail",
		Err: &awid.CrossRegistryNotFoundError{Address: "frozen.example/alice",
			Err: &registrysel.FrozenRegistryError{Origin: registrysel.FrozenOrigin, DNSName: "_awid.frozen.example"}}}, "frozen.example/alice")
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "registry_frozen" {
		t.Fatalf("err = %#v, want the registry_frozen refusal", err)
	}
}
