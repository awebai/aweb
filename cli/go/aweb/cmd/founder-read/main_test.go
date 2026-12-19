package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

func TestPublicCLIAnswerKeepsIntegralChainVersions(t *testing.T) {
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Certificates map[string]struct {
			Signed map[string]any `json:"signed"`
		} `json:"certificates"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	answer := orgcreate.Result{FounderChain: map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{corpus.Certificates["alice"].Signed}}}
	public, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := decodeExpected(public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awid.IDChainFromBundle(expected.FounderChain); err != nil {
		t.Fatalf("reader rejected the real public chain after JSON decode: %v", err)
	}
	// UseNumber preserves the profile's exact integral form; it must not turn a
	// fractional/exponent version into an integer or accept trailing documents.
	for _, version := range []json.Number{"1.5", "1e0"} {
		// Keep the entire valid signed leaf, changing only the bundle version.
		answer.FounderChain["v"] = version
		bad, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := decodeExpected(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := awid.IDChainFromBundle(parsed.FounderChain); err == nil {
			t.Fatal("invalid version was accepted")
		}
	}

	if _, err := decodeExpected(append(public, []byte(` {}`)...)); err == nil {
		t.Fatal("second JSON document was accepted")
	}
}
