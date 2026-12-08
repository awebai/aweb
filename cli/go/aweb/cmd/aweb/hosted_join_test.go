package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func hostedToken(t *testing.T, base string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedJoinFixtureBearer", "a": base})
	return "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(raw)
}

func runJoin(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := newRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(append([]string{"team", "join"}, args...))
	err := root.Execute()
	return out.String() + errOut.String(), err
}

func TestHostedJoinFlagsApplyOnlyWithHosted(t *testing.T) {
	for _, args := range [][]string{{"--address", "bob@example.com"}, {"--name", "bob"}} {
		_, err := runJoin(t, "", append(args, "--human", "did:aw:bob", "--human-domain", "bob-issuer.test")...)
		if err == nil || !strings.Contains(err.Error(), "only with --hosted") {
			t.Errorf("%v without --hosted: %v", args, err)
		}
	}
}

func TestHostedJoinRefusesBeforeAnyServiceCall(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cases := map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"no invitation":   {"", []string{"--hosted", "--address", "bob@example.com"}, "invitation"},
		"not a token":     {"hello\n", []string{"--hosted", "--address", "bob@example.com"}, ""},
		"no api mount":    {hostedToken(t, "https://app.example.test/other") + "\n", []string{"--hosted", "--address", "bob@example.com"}, "API base"},
		"no address":      {hostedToken(t, "https://app.example.test/api") + "\n", []string{"--hosted"}, "--address"},
		"only the domain": {hostedToken(t, "https://app.example.test/api") + "\n", []string{"--hosted", "--address", "b@x", "--human-domain", "bob-issuer.test"}, ""},
	}
	for name, c := range cases {
		out, err := runJoin(t, c.stdin, c.args...)
		if err == nil {
			t.Errorf("%s: joined: %s", name, out)
			continue
		}
		if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %v, want it to name %q", name, err, c.want)
		}
		if strings.Contains(out+err.Error(), "aw_inv_hostedJoinFixtureBearer") {
			t.Errorf("%s: the invitation's bearer was printed", name)
		}
	}
}
