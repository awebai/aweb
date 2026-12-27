package main

import (
	"net/http"
	"strings"
	"testing"

	awid "github.com/awebai/aw/awid"
)

func TestRotateRefusalExplainsTheBodyLimit(t *testing.T) {
	err := rotateRefusal("ops:big.example", &awid.RegistryError{StatusCode: http.StatusRequestEntityTooLarge, Detail: "Request body too large"})
	for _, want := range []string{"AWID_ROTATE_MAX_BODY_BYTES", "the team key is unchanged", "ops:big.example"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("413 refusal %q does not say %q", err, want)
		}
	}
}
