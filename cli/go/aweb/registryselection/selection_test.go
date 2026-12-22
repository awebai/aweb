package registryselection

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

type records map[string][]string

func (r records) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := r[name]; ok {
		return v, nil
	}
	return nil, fmt.Errorf("unexpected DNS name %s", name)
}
func TestBridgeKeepsPinPolicyAndTypedRefusals(t *testing.T) {
	pub, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	controller := awid.ComputeDIDKey(pub)
	const domain = "acme.example"
	const pin = "https://registry.acme.example"
	for _, c := range []struct{ field, code string }{
		{"", ""}, {" registry=" + pin + ";", ""},
		{" registry=" + registrysel.FrozenOrigin + ";", "frozen"},
		{" registry=https://other.example;", "mismatch"},
	} {
		resolver := records{"_awid." + domain: {"awid=v1; controller=" + controller + ";" + c.field}}
		authority, err := CheckPin(t.Context(), resolver, domain, pin)
		switch c.code {
		case "":
			if err != nil || authority.RegistryURL != pin || authority.ControllerDID != controller {
				t.Fatalf("valid neighbour: %+v %v", authority, err)
			}
		case "frozen":
			var e *FrozenRegistryError
			if !errors.As(err, &e) || e.DNSName != "_awid."+domain {
				t.Fatalf("frozen: %v", err)
			}
		case "mismatch":
			var e *RegistryMismatchError
			if !errors.As(err, &e) || e.Expected != pin || e.Found != "https://other.example" {
				t.Fatalf("mismatch: %v", err)
			}
		}
	}
	// An explicit frozen pin refuses before DNS, even with no resolver supplied.
	_, err = CheckPin(t.Context(), nil, domain, registrysel.FrozenOrigin)
	var frozen *FrozenRegistryError
	if !errors.As(err, &frozen) || err.Error() != "the pinned registry "+registrysel.FrozenOrigin+" is the frozen registry" {
		t.Fatalf("frozen pin diagnostic: %v", err)
	}
}
