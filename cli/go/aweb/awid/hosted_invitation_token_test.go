package awid_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

const invitationBearerFixture = "aw_inv_fixture_secret"

func hostedEnvelope(raw string) string {
	return "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func hostedToken(version int, inner, service string) string {
	b, _ := json.Marshal(map[string]any{"v": version, "t": inner, "a": service})
	return hostedEnvelope(string(b))
}

func TestHostedInvitationTokenRetainsCarrierAndMount(t *testing.T) {
	for _, c := range []struct{ service, want string }{
		{"https://example.test", "https://example.test"},
		{"https://example.test/api/", "https://example.test/api"},
		{"https://example.test/mount/api", "https://example.test/mount/api"},
		{"http://localhost:1234/mount/api/", "http://localhost:1234/mount/api"},
	} {
		t.Run(c.service, func(t *testing.T) {
			original := hostedToken(1, invitationBearerFixture, c.service)
			token, err := awid.ReadHostedInvitationToken(strings.NewReader(" \n" + original + "\r\n"))
			if err != nil || token.Encoded() != original || token.ServiceURL() != c.want {
				t.Fatal("token or mount changed")
			}
		})
	}
	// Layout, escaping and an extension of the unsigned carrier are preserved,
	// as by the released inspect parser; this is not a new canonical artifact.
	original := hostedEnvelope(`{ "a":"https:\/\/example.test\/api", "t":"aw_inv_fixture_secret", "v":1, "extension":true }`)
	token, err := awid.ParseHostedInvitationToken(original)
	if err != nil || token.Encoded() != original || token.ServiceURL() != "https://example.test/api" {
		t.Fatal("carrier was rewritten or unnecessarily canonicalized")
	}
}

func TestHostedInvitationTokenServiceComparison(t *testing.T) {
	token, _ := awid.ParseHostedInvitationToken(hostedToken(1, invitationBearerFixture, "https://example.test/mount/api"))
	for _, c := range []struct {
		service string
		matches bool
	}{
		{"https://example.test/mount", true},
		{"https://example.test/mount/api", true},
		{"https://example.test/mount/api/", true},
		{"https://example.test", false},
		{"https://other.test/mount/api", false},
		{"http://example.test/mount/api", false},
		{"https://example.test:1234/mount/api", false},
		{"https://example.test/another/api", false},
		{"https://example.test/mount/api?token=secret", false},
		{"https://user:pass@example.test/mount/api", false},
	} {
		t.Run(c.service, func(t *testing.T) {
			if token.MatchesService(c.service) != c.matches {
				t.Fatal("routing service comparison changed a mount or authority")
			}
		})
	}
	var zero awid.HostedInvitationToken
	if zero.Encoded() != "" || zero.ServiceURL() != "" || zero.MatchesService("https://example.test") {
		t.Fatal("zero token selected a destination")
	}
}

func TestHostedInvitationTokenSafeRefusals(t *testing.T) {
	valid := hostedToken(1, invitationBearerFixture, "https://example.test/api")
	for _, c := range []struct {
		name, input, code string
		exit              int
	}{
		{"empty", "", "malformed_token", 2},
		{"two-lines", valid + "\n" + valid, "malformed_token", 2},
		{"alphabet", valid + "!", "malformed_token", 1},
		{"legacy", "aw_inv_" + strings.Repeat("A", 43), "malformed_token", 1},
		{"legacy-v1-collision", "aw_inv_v1_" + strings.Repeat("A", 40), "malformed_token", 1},
		{"no-envelope", invitationBearerFixture, "malformed_token", 1},
		{"version-prefix", "aw_inv_v2_future", "unsupported_version", 1},
		{"version-body", hostedToken(2, invitationBearerFixture, "https://example.test"), "unsupported_version", 1},
		{"base64", "aw_inv_v1_A", "malformed_token", 1},
		{"json", hostedEnvelope("not-json-" + invitationBearerFixture), "malformed_token", 1},
		{"missing-locator", hostedEnvelope(`{"v":1,"t":"aw_inv_fixture_secret"}`), "malformed_token", 1},
		{"mistyped-version", hostedEnvelope(`{"v":"1","t":"aw_inv_fixture_secret","a":"https://example.test"}`), "malformed_token", 1},
		{"mistyped-inner", hostedEnvelope(`{"v":1,"t":[],"a":"https://example.test"}`), "malformed_token", 1},
		{"inner-alphabet", hostedToken(1, "aw_inv_bad!", "https://example.test"), "malformed_token", 1},
		{"inner-too-long", hostedToken(1, "aw_inv_"+strings.Repeat("x", 250), "https://example.test"), "malformed_token", 1},
		{"credentials", hostedToken(1, invitationBearerFixture, "https://user:pass@example.test"), "malformed_token", 1},
		{"reflected-credentials", hostedToken(1, invitationBearerFixture, "https://user:"+invitationBearerFixture+"@example.test"), "malformed_token", 1},
		{"ordinary-query", hostedToken(1, invitationBearerFixture, "https://example.test/?a=b"), "malformed_token", 1},
		{"query", hostedToken(1, invitationBearerFixture, "https://example.test/?token="+invitationBearerFixture), "malformed_token", 1},
		{"empty-query", hostedToken(1, invitationBearerFixture, "https://example.test/?"), "malformed_token", 1},
		{"fragment", hostedToken(1, invitationBearerFixture, "https://example.test/#"+invitationBearerFixture), "malformed_token", 1},
		{"ordinary-fragment", hostedToken(1, invitationBearerFixture, "https://example.test/#section"), "malformed_token", 1},
		{"secret-path", hostedToken(1, invitationBearerFixture, "https://example.test/"+invitationBearerFixture), "malformed_token", 1},
		{"secret-suffix", hostedToken(1, invitationBearerFixture, "https://example.test/fixture_secret"), "malformed_token", 1},
		{"escaped-secret-path", hostedToken(1, invitationBearerFixture, "https://example.test/%61w_inv_fixture_secret"), "malformed_token", 1},
		{"scheme", hostedToken(1, invitationBearerFixture, "file:///tmp/fixture"), "malformed_token", 1},
		{"scheme-with-host", hostedToken(1, invitationBearerFixture, "ftp://example.test/api"), "malformed_token", 1},
		{"relative", hostedToken(1, invitationBearerFixture, "/api"), "malformed_token", 1},
		{"opaque", hostedToken(1, invitationBearerFixture, "https:opaque"), "malformed_token", 1},
		{"url-parser", hostedToken(1, invitationBearerFixture, "https://example.test/%"), "malformed_token", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			token, err := awid.ParseHostedInvitationToken(c.input)
			var typed *awid.HostedInvitationTokenError
			if !errors.As(err, &typed) || typed.Code() != c.code || typed.ExitCode() != c.exit || token.Encoded() != "" || token.ServiceURL() != "" {
				t.Fatal("refusal lost classification or retained token data")
			}
			for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
				out := fmt.Sprintf(verb, err)
				if strings.Contains(out, invitationBearerFixture) || strings.Contains(out, c.input) && c.input != "" {
					t.Fatal("parser error exposed input")
				}
			}
		})
	}
}

type failingInvitationReader struct{}

func (failingInvitationReader) Read([]byte) (int, error) {
	return 0, errors.New(invitationBearerFixture)
}

func TestHostedInvitationTokenInputBoundAndReaderError(t *testing.T) {
	original := hostedToken(1, invitationBearerFixture, "https://example.test/api")
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprint(extra), func(t *testing.T) {
			input := strings.Repeat(" ", awid.HostedInvitationTokenInputLimit-len(original)+extra) + original
			token, err := awid.ReadHostedInvitationToken(strings.NewReader(input))
			if extra == 0 {
				if err != nil || token.Encoded() != original {
					t.Fatal("valid input at bound refused")
				}
			} else if err == nil || token.Encoded() != "" {
				t.Fatal("input above bound accepted")
			}
		})
	}
	for _, reader := range []io.Reader{nil, failingInvitationReader{}} {
		token, err := awid.ReadHostedInvitationToken(reader)
		if err == nil || strings.Contains(err.Error(), invitationBearerFixture) || token.Encoded() != "" {
			t.Fatal("reader failure exposed capability or returned a token")
		}
	}
	reader := strings.NewReader(strings.Repeat(" ", awid.HostedInvitationTokenInputLimit*2))
	_, _ = awid.ReadHostedInvitationToken(reader)
	if reader.Len() != awid.HostedInvitationTokenInputLimit-1 {
		t.Fatal("reader consumed more than the input bound plus one byte")
	}
}

func TestHostedInvitationTokenWithholdsPrivateContainerValues(t *testing.T) {
	original := hostedToken(1, invitationBearerFixture, "https://example.test/api")
	token, _ := awid.ParseHostedInvitationToken(original)
	container := struct{ token awid.HostedInvitationToken }{token}
	for _, value := range []any{token, &token, container, &container} {
		for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
			out := fmt.Sprintf(verb, value)
			if strings.Contains(out, original) || strings.Contains(out, invitationBearerFixture) || strings.Contains(out, "example.test") {
				t.Fatal("ordinary formatting exposed a bearer or locator")
			}
		}
	}
	b, _ := json.Marshal(token)
	if string(b) != "{}" || token.Encoded() != original {
		t.Fatal("JSON exposed a bearer or explicit accessor lost it")
	}
}

func TestHostedInvitationTokenForwardsOriginalToNewInspectPath(t *testing.T) {
	var gotToken, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error("invalid request body")
		}
		gotToken = body.Token
		w.WriteHeader(404)
		fmt.Fprint(w, `{"code":"invitation_unknown"}`)
	}))
	defer server.Close()
	original := hostedToken(1, invitationBearerFixture, server.URL+"/mount/api/")
	token, err := awid.ParseHostedInvitationToken(original)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(struct {
		Token string `json:"token"`
	}{token.Encoded()})
	client, err := awid.New(token.ServiceURL())
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.PostAgentInvitation(context.Background(), awid.AgentInvitationInspect, body)
	if err != nil || response.StatusCode() != 404 || gotToken != original || gotPath != "/mount/api/v1/spawn/agent-invitations/inspect" {
		t.Fatal("inspection changed token bytes or selected another target")
	}
}
