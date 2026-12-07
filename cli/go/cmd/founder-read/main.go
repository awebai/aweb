// founder-read is a test reader for the real founder CLI journey. It mounts
// only a public --json answer, never a home or a signing key.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/awebai/aw/internal/orgcreate"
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
		err = json.Unmarshal(raw, &expected)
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
