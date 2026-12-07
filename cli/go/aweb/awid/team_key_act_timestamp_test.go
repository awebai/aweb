package awid

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

const teamKeyActTimestampVectorPath = "../../../../test-vectors/trust/team-key-act-timestamp-v1.json"

type teamKeyActTimestampVector struct {
	Name      string `json:"name"`
	Timestamp string `json:"timestamp"`
	Valid     bool   `json:"valid"`
	InstantUS string `json:"instant_us"`
	OffsetUS  string `json:"offset_us"`
}

func loadTeamKeyActTimestampVectors(t *testing.T) []teamKeyActTimestampVector {
	t.Helper()
	raw, err := os.ReadFile(teamKeyActTimestampVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema  string                      `json:"schema"`
		Vectors []teamKeyActTimestampVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "aweb.trust.team-key-act-timestamp.v1" || len(doc.Vectors) == 0 {
		t.Fatalf("schema %q with %d vectors", doc.Schema, len(doc.Vectors))
	}
	return doc.Vectors
}

// A signed team key act's timestamp is read exactly as the SDK reads it: the
// shared vectors (awid/tests/test_team_key_act_timestamp_vectors.py holds the
// SDK to them) give each value's verdict, instant and offset.
func TestTeamKeyActTimestampMatchesTheSharedVectors(t *testing.T) {
	for _, v := range loadTeamKeyActTimestampVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			got, err := parseTeamKeyActTimestamp(v.Timestamp)
			if !v.Valid {
				if err == nil {
					t.Fatalf("read %q as %v; the SDK refuses it", v.Timestamp, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused %q; the SDK reads it: %v", v.Timestamp, err)
			}
			instant, _ := strconv.ParseInt(v.InstantUS, 10, 64)
			offset, _ := strconv.ParseInt(v.OffsetUS, 10, 64)
			if us := got.Unix()*1_000_000 + int64(got.Nanosecond()/1000); us != instant {
				t.Fatalf("read %q as instant %d, the SDK as %d", v.Timestamp, us, instant)
			}
			_, zone := got.Zone()
			if offset%1_000_000 == 0 && int64(zone)*1_000_000 != offset {
				t.Fatalf("read %q with offset %ds, the SDK with %dus", v.Timestamp, zone, offset)
			}
		})
	}
}

// The verifier reads the act's timestamp in the same profile: a controller's
// act signed with any timestamp the SDK reads verifies, and one it refuses is
// malformed, over the original signed bytes, unchanged.
func TestVerifyTeamKeyActReadsTheSignedTimestampProfile(t *testing.T) {
	f := newKeyActFixture(t)
	for _, v := range loadTeamKeyActTimestampVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]any{
				"v": 2, "type": controllerRequestType, "domain": "acme.example", "name": "builders",
				"operation": "create_team", "team_did_key": f.teamDIDKey, "timestamp": v.Timestamp,
			})
			if err != nil {
				t.Fatal(err)
			}
			act, err := VerifyTeamKeyAct(f.signed(payload), "acme.example", "builders", f.teamDIDKey)
			if !v.Valid {
				if keyActReason(err) != "malformed" {
					t.Fatalf("verified %+v (%v); the SDK refuses its timestamp", act, err)
				}
				return
			}
			instant, _ := strconv.ParseInt(v.InstantUS, 10, 64)
			if err != nil || act.SignedAt.Unix()*1_000_000+int64(act.SignedAt.Nanosecond()/1000) != instant {
				t.Fatalf("act signed at %q: %+v, %v", v.Timestamp, act, err)
			}
		})
	}
}
