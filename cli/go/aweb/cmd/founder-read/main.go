// founder-read is a test reader for the real founder CLI journey. It mounts
// only a public --json answer, never a home or a signing key.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/awebai/aw/aweb/internal/orgcreate"
)

func main() {
	file := flag.String("expect", "", "Original public CLI JSON answer")
	absent := flag.Bool("absent", false, "Require namespace and subject to be absent")
	flag.Parse()
	if *file == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: founder-read --expect FILE [--absent]")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*file)
	var expected orgcreate.Result
	if err == nil {
		expected, err = decodeExpected(raw)
	}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		err = orgcreate.VerifyPublic(ctx, expected, *absent)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mode := "current"
	if *absent {
		mode = "absent"
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"verified": true, "mode": mode, "domain": expected.Domain, "registry_url": expected.Registry, "founder_id": expected.FounderID, "founder_key": expected.FounderKey, "admin_team_id": expected.AdminTeamID})
}

// The signed-chain profile requires integer/json.Number version values. Keep
// the public answer's exact JSON numbers, as the retained-state reader does.
func decodeExpected(raw []byte) (orgcreate.Result, error) {
	var expected orgcreate.Result
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&expected); err != nil {
		return expected, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return expected, fmt.Errorf("expected exactly one public CLI result document")
	}
	return expected, nil
}
