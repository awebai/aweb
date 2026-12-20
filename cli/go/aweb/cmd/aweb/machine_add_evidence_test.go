package main

import (
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// An import uses the status its approval read only for that issuer at that
// registry, and only while it is fresh, counting the time since the read.
func TestAnIssuersEvidenceIsUsedWhileFresh(t *testing.T) {
	const id, registry = "did:aw:issuer", "https://registry.example"
	age := 20.0
	read := func(ago time.Duration) *issuerEvidence {
		return &issuerEvidence{evidence: &awid.IDChainEvidence{AgeSeconds: &age}, id: id, registry: registry, at: time.Now().Round(0).Add(-ago)}
	}
	if got := read(10*time.Second).current(id, registry); got == nil || *got.AgeSeconds < 30 || *got.AgeSeconds > 60 {
		t.Fatalf("read 10 seconds ago, aged 20 then: %+v", got)
	}
	if age != 20 {
		t.Fatalf("the evidence read is now aged %v", age)
	}
	for name, got := range map[string]*awid.IDChainEvidence{
		"not read":         (*issuerEvidence)(nil).current(id, registry),
		"no answer":        (&issuerEvidence{evidence: &awid.IDChainEvidence{}, id: id, registry: registry, at: time.Now().Round(0)}).current(id, registry),
		"stale":            read(41*time.Second).current(id, registry),
		"read in future":   read(-time.Minute).current(id, registry),
		"another issuer":   read(0).current("did:aw:other", registry),
		"another registry": read(0).current(id, "https://other.example"),
	} {
		if got != nil {
			t.Errorf("%s: used, aged %v", name, *got.AgeSeconds)
		}
	}
}
