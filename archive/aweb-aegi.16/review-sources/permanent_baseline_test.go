package main

import "testing"

func TestPermanentRunBaselineGenericMint(t *testing.T) {
	world := newMintWorld(t)
	first := world.mint(t, world.resident, grantMintRequest{
		Scopes: []string{"mail.read", "mail.send", "events.read"},
		TTL: grantNeverTTL, Label: "95f3eec0-9b4e-4874-ae72-000000000001", Out: seatPath(t),
	})
	second := world.mint(t, world.resident, grantMintRequest{
		Scopes: []string{"mail.read", "mail.send", "events.read"},
		TTL: grantNeverTTL, Label: "95f3eec0-9b4e-4874-ae72-000000000001", Out: seatPath(t),
	})
	if first.GrantID == second.GrantID || world.shown(t, first.GrantID).Status != "active" ||
		world.shown(t, second.GrantID).Status != "active" {
		t.Fatal("generic mint should leave two distinct grants under the resident")
	}
	t.Log("generic mint creates two independent active grants for the same local label")
}
