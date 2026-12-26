package awid

import (
	"errors"
	"net/http"
	"testing"
)

// What a person is told of a send that a read stopped is said around the
// read's error, which keeps its shape for the programs that make one, its
// cause and its class.
func TestNotSentKeepsTheUnansweredRead(t *testing.T) {
	cause := &APIError{StatusCode: http.StatusServiceUnavailable, Body: `{"detail":"The registry is away."}`}
	read := &UnansweredReadError{cause}
	err := NotSent("Whether bob is in your team could not be checked now.", read)
	if got, want := err.Error(), "Whether bob is in your team could not be checked now. Nothing was sent; send it again later.\nDetail: HTTP 503: The registry is away."; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	var unread *UnansweredReadError
	if !errors.As(err, &unread) || unread != read || !errors.Is(err, cause) || !RecipientRegistryUnavailable(err) || DescribeError(err).Reason != ErrorCodeRecipientRegistryUnavailable {
		t.Fatalf("the class or the cause is lost: %+v", DescribeError(err))
	}
}
