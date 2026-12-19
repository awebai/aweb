package awid_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// A public caller can copy the exported response without requesting Body().
// Formatting either form must keep even a reflected bearer out of diagnostics.
func TestAgentInvitationResponseFormattingWithholdsBody(t *testing.T) {
	const secret = "aw_inv_v1_fixture-reflected-bearer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, secret)
	}))
	defer server.Close()
	client, err := awid.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.PostAgentInvitation(context.Background(), awid.AgentInvitationInspect, []byte(`{"token":"`+secret+`"}`))
	if err != nil || response == nil || response.StatusCode() != 403 {
		t.Fatalf("transport result %v: %v", response, err)
	}
	if string(response.Body()) != secret {
		t.Fatal("explicit body accessor did not retain the response")
	}
	// fmt cannot invoke a method through another package's unexported field.
	// Check the private representation as well as the public method sets.
	container := struct {
		response awid.AgentInvitationHTTPResponse
	}{*response}
	pointerContainer := struct {
		response *awid.AgentInvitationHTTPResponse
	}{response}
	hexBody := fmt.Sprintf("%#v", []byte(secret))
	hexBody = hexBody[strings.IndexByte(hexBody, '{'):]
	for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
		t.Run("private-container/"+verb, func(t *testing.T) {
			for _, value := range []any{container, &container, pointerContainer, &pointerContainer} {
				got := fmt.Sprintf(verb, value)
				if strings.Contains(got, secret) || strings.Contains(got, fmt.Sprint([]byte(secret))) || strings.Contains(got, hexBody) {
					t.Fatal("formatting an unexported container field exposed the retained body")
				}
			}
		})
	}
	for _, form := range []struct {
		name  string
		value any
	}{
		{"pointer", response},
		{"value", *response},
	} {
		t.Run(form.name, func(t *testing.T) {
			encoded, err := json.Marshal(form.value)
			if err != nil || string(encoded) != "{}" {
				t.Fatal("JSON exposed private response state")
			}
			for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
				t.Run(verb, func(t *testing.T) {
					got := fmt.Sprintf(verb, form.value)
					pointer := fmt.Sprintf(verb, response)
					if strings.Contains(got, secret) || strings.Contains(pointer, secret) || !strings.Contains(got, "403") || got != pointer {
						t.Fatal("normal formatting exposed private body bytes or treated a copied value differently")
					}
				})
			}
		})
	}
}
