package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The service's answers to a leave: only its own words that the membership
// has ended, or will, let the caller destroy the home.
func TestTeamLeaveAnswers(t *testing.T) {
	root := t.TempDir()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKeyExclusive(filepath.Join(root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		status             int
		body, left, refuse string
	}{
		{200, `{"state":"left","certificate_id":"c-1"}`, "left", ""},
		{202, `{"state":"pending"}`, "pending", ""},
		{200, `{"state":"left","certificate_id":"c-2"}`, "", ""},
		{200, `{"state":"pending"}`, "", ""},
		{202, `{"state":"pending","more":1}`, "", ""},
		{409, `{"code":"team_not_in_service_custody"}`, "", "team_not_in_service_custody"},
		{404, `{"code":"membership_unknown"}`, "", "membership_unknown"},
		{409, `{"code":"Anything <else>"}`, "", ""},
		{502, `<html>`, "", ""},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ := io.ReadAll(r.Body)
			if string(got) != `{"certificate_id":"c-1","team_id":"work:acme.example"}` {
				t.Errorf("the leave sent %s", got)
			}
			w.WriteHeader(c.status)
			io.WriteString(w, c.body)
		}))
		out, err := executeTeamLeave(context.Background(), standinghome.Home{Root: root}, teamLeaveRequest{Team: "work", Namespace: "acme.example", CertificateID: "c-1", Service: server.URL + "/api"}, nil)
		server.Close()
		var refused *refusal
		if c.left != "" && (err != nil || out.Status != c.left) {
			t.Errorf("%d %s: %+v, %v", c.status, c.body, out, err)
		}
		if c.left == "" && err == nil {
			t.Errorf("%d %s was taken for a leave", c.status, c.body)
		}
		if got := errors.As(err, &refused); got != (c.refuse != "") || got && refused.code != c.refuse {
			t.Errorf("%d %s: %v", c.status, c.body, err)
		}
	}
}
