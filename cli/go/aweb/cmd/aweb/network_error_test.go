package main

import (
	"net/http"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// The server's typed recipient refusals reach the person as plain text,
// keyed on the stable reason; any other 404 keeps the generic text. aw's
// TestNetworkErrorMapsTypedRecipientRefusals (cli/go/cmd/aw/network_test.go),
// with aweb's command name.
func TestNetworkErrorMapsTypedRecipientRefusals(t *testing.T) {
	t.Parallel()
	typed := func(reason string) error {
		return &awid.APIError{StatusCode: http.StatusNotFound, Body: `{"detail":"` + reason + `","reason":"` + reason + `","retryable":false,"correlation_id":"5836a664-515f-4ce7-a53e-def8406fa5f2"}`}
	}
	for _, tc := range []struct {
		name, target string
		err          error
		want         string
	}{
		{"typo in the team", "local/bbo", typed("recipient_identity_not_found"),
			"local/bbo is not a member of your team or a registered address. Check the name with `aweb workspace status`."},
		{"registered but not resident", "acme.test/person", &awid.APIError{StatusCode: http.StatusNotFound, Body: `{"detail":"The recipient is not set up for messaging on the server this address points to. Ask the recipient or the person who manages that server to check the address and the recipient's messaging setup.","reason":"recipient_identity_not_found","retryable":false}`},
			"The recipient is not set up for messaging on the server this address points to. Ask the recipient or the person who manages that server to check the address and the recipient's messaging setup."},
		{"local identity in another team", "acme.test/grace", typed("local_recipient_route_missing"),
			awid.UnreachableAddressText("acme.test/grace")},
		{"other 404", "aweb/merlin", &awid.APIError{StatusCode: http.StatusNotFound, Body: `{"detail":"Target not found"}`},
			"agent not found: aweb/merlin"},
	} {
		if got := networkError(tc.err, tc.target); got == nil || got.Error() != tc.want {
			t.Fatalf("%s: got %v, want %q", tc.name, got, tc.want)
		}
	}
}

// aw's TestNetworkErrorPreservesSpecificRecipientRefusalMetadata
// (cli/go/cmd/aw/network_test.go): the plain text keeps the refusal's
// status, detail and reason.
func TestNetworkErrorPreservesSpecificRecipientRefusalMetadata(t *testing.T) {
	t.Parallel()
	err := &awid.APIError{StatusCode: http.StatusNotFound, Body: `{"detail":"Check messaging setup.","reason":"recipient_identity_not_found","retryable":false}`}
	got := awid.DescribeError(networkError(err, "acme.test/person"))
	if got != awid.DescribeError(err) {
		t.Fatalf("recipient refusal lost structured metadata: %+v", got)
	}
}

// Under --json a mapped 404 keeps the server's refusal: the envelope carries
// its status, detail and reason. The message is the text stderr prints
// (docs/cli-command-reference.md): the server's sentence for a reasoned
// refusal, and for the generic one the sentence naming the target, since the
// service's mail refusal does not name it.
func TestNetworkErrorEnvelopeKeepsTheServerRefusal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, target, body, message, detail, reason string
	}{
		{"registered but not resident", "acme.test/person",
			`{"detail":"Check messaging setup.","reason":"recipient_identity_not_found","retryable":false}`,
			"Check messaging setup.", "Check messaging setup.", "recipient_identity_not_found"},
		{"other 404", "aweb/merlin", `{"detail":"Target not found"}`,
			"agent not found: aweb/merlin", "Target not found", ""},
	} {
		mapped := networkError(&awid.APIError{StatusCode: http.StatusNotFound, Body: tc.body}, tc.target)
		got := errorEnvelope(mapped, codedRefusalText(mapped, mapped.Error())).Error
		want := cliErrorBody{Code: "http_error", Message: tc.message, HTTPStatus: http.StatusNotFound, Detail: tc.detail, Reason: tc.reason}
		if got != want {
			t.Fatalf("%s: envelope %+v, want %+v", tc.name, got, want)
		}
	}
}
