package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The binary links this client's own libraries only: another copy of awid,
// its own or one another module brings, would decide trust a second way.
func TestTheBinaryLinksOneAwid(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "github.com/awebai/aw/aweb/awid\n") {
		t.Fatal("the binary's packages do not list its own awid")
	}
	for _, linked := range strings.Fields(string(out)) {
		if strings.HasPrefix(linked, "github.com/awebai/") && !strings.HasPrefix(linked, "github.com/awebai/aw/aweb") {
			t.Errorf("the binary links %s", linked)
		}
	}
}
