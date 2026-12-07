package awid

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// keyActFixture is a namespace controller and a team key, and the act the
// controller signs naming that key, as the standing registry's create_team
// signs it (internal/standingregistry controllerWrite).
type keyActFixture struct {
	controller ed25519.PrivateKey
	teamDIDKey string
}

func newKeyActFixture(t *testing.T) keyActFixture {
	t.Helper()
	_, controller, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return keyActFixture{controller: controller, teamDIDKey: ComputeDIDKey(teamPub)}
}

func (f keyActFixture) signerDIDKey() string {
	return ComputeDIDKey(f.controller.Public().(ed25519.PublicKey))
}

// act is the controller's signed covering-v2 act for operation with claims.
func (f keyActFixture) act(t *testing.T, operation string, claims map[string]any) TeamKeyActRecord {
	t.Helper()
	payload, err := ControllerRequestPayload("https://registry.example", "POST", "/v1/namespaces/acme.example/teams", []byte("{}"), "2026-12-06T12:00:00Z", "acme.example", operation, claims)
	if err != nil {
		t.Fatal(err)
	}
	return f.signed(payload)
}

func (f keyActFixture) signed(payload []byte) TeamKeyActRecord {
	return TeamKeyActRecord{
		TeamDIDKey:    f.teamDIDKey,
		SignerDIDKey:  f.signerDIDKey(),
		SignedPayload: base64.RawURLEncoding.EncodeToString(payload),
		Signature:     base64.RawStdEncoding.EncodeToString(ed25519.Sign(f.controller, payload)),
	}
}

func (f keyActFixture) createAct(t *testing.T) TeamKeyActRecord {
	return f.act(t, "create_team", map[string]any{"name": "builders", "team_did_key": f.teamDIDKey})
}

func keyActReason(err error) string {
	if refused, ok := err.(*TeamKeyActError); ok {
		return refused.Reason
	}
	return ""
}

// The controller's create_team act names exactly this team and key, signed by
// the signer it states; a rotate_team_key act names the team's new key.
func TestVerifyTeamKeyActAcceptsTheControllersActForTheTeamAndKey(t *testing.T) {
	f := newKeyActFixture(t)
	act, err := VerifyTeamKeyAct(f.createAct(t), "acme.example", "builders", f.teamDIDKey)
	if err != nil {
		t.Fatalf("create act: %v", err)
	}
	if act.SignerDIDKey != f.signerDIDKey() || act.TeamDIDKey != f.teamDIDKey || act.Domain != "acme.example" || act.Name != "builders" || act.Operation != "create_team" {
		t.Fatalf("verified %+v", act)
	}
	rotated := f.act(t, "rotate_team_key", map[string]any{"name": "builders", "new_team_did_key": f.teamDIDKey})
	if act, err := VerifyTeamKeyAct(rotated, "acme.example", "builders", f.teamDIDKey); err != nil || act.Operation != "rotate_team_key" {
		t.Fatalf("rotate act: %+v, %v", act, err)
	}
}

// The released spellings the SDK reads are read the same: a legacy act with
// no envelope version, and a URL-alphabet signature.
func TestVerifyTeamKeyActReadsTheReleasedSpellings(t *testing.T) {
	f := newKeyActFixture(t)
	legacy, err := json.Marshal(map[string]any{"domain": "acme.example", "name": "builders", "operation": "rotate_team_key", "new_team_did_key": f.teamDIDKey, "timestamp": "2026-12-06T12:00:00+00:00"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTeamKeyAct(f.signed(legacy), "acme.example", "builders", f.teamDIDKey); err != nil {
		t.Fatalf("legacy act: %v", err)
	}
	act := f.createAct(t)
	raw, err := base64.RawStdEncoding.DecodeString(act.Signature)
	if err != nil {
		t.Fatal(err)
	}
	act.Signature = base64.URLEncoding.EncodeToString(raw)
	if _, err := VerifyTeamKeyAct(act, "acme.example", "builders", f.teamDIDKey); err != nil {
		t.Fatalf("URL-alphabet signature: %v", err)
	}
}

// Each act that does not establish this team's key is refused with its own
// reason: the SDK's (awid/team_key_acts.py verify_team_key_act).
func TestVerifyTeamKeyActRefusesWhatDoesNotEstablishTheKey(t *testing.T) {
	f := newKeyActFixture(t)
	other := newKeyActFixture(t)
	envelope := func(t *testing.T, mutate func(map[string]any)) TeamKeyActRecord {
		raw, err := base64.RawURLEncoding.DecodeString(f.createAct(t).SignedPayload)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		mutate(payload)
		changed, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return f.signed(changed)
	}
	for _, tc := range []struct {
		name   string
		act    func(t *testing.T) TeamKeyActRecord
		domain string
		team   string
		key    string
		reason string
	}{
		{"another team's name", f.createAct, "acme.example", "other", f.teamDIDKey, "team_mismatch"},
		{"another namespace", f.createAct, "other.example", "builders", f.teamDIDKey, "team_mismatch"},
		{"another key", f.createAct, "acme.example", "builders", other.teamDIDKey, "key_mismatch"},
		{"a rotate act naming the old key only", func(t *testing.T) TeamKeyActRecord {
			return f.act(t, "rotate_team_key", map[string]any{"name": "builders", "team_did_key": f.teamDIDKey, "new_team_did_key": other.teamDIDKey})
		}, "acme.example", "builders", f.teamDIDKey, "key_mismatch"},
		{"another operation", func(t *testing.T) TeamKeyActRecord {
			return f.act(t, "delete_team", map[string]any{"name": "builders", "team_did_key": f.teamDIDKey})
		}, "acme.example", "builders", f.teamDIDKey, "wrong_operation"},
		{"another envelope type", func(t *testing.T) TeamKeyActRecord {
			return envelope(t, func(p map[string]any) { p["type"] = "aweb.other" })
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"another envelope version", func(t *testing.T) TeamKeyActRecord {
			return envelope(t, func(p map[string]any) { p["v"] = 3 })
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"a timestamp without a zone", func(t *testing.T) TeamKeyActRecord {
			return envelope(t, func(p map[string]any) { p["timestamp"] = "2026-12-06T12:00:00" })
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"a payload that is not an object", func(t *testing.T) TeamKeyActRecord {
			return f.signed([]byte(`["create_team"]`))
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"a payload over the bound", func(t *testing.T) TeamKeyActRecord {
			return envelope(t, func(p map[string]any) { p["pad"] = strings.Repeat("x", maxTeamKeyActPayload) })
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"a payload that is not base64url", func(t *testing.T) TeamKeyActRecord {
			act := f.createAct(t)
			act.SignedPayload = "not base64!"
			return act
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"no signer", func(t *testing.T) TeamKeyActRecord {
			act := f.createAct(t)
			act.SignerDIDKey = ""
			return act
		}, "acme.example", "builders", f.teamDIDKey, "malformed"},
		{"another signer than the one that signed", func(t *testing.T) TeamKeyActRecord {
			act := f.createAct(t)
			act.SignerDIDKey = other.signerDIDKey()
			return act
		}, "acme.example", "builders", f.teamDIDKey, "bad_signature"},
		{"a signature over other bytes", func(t *testing.T) TeamKeyActRecord {
			act := f.createAct(t)
			act.Signature = other.createAct(t).Signature
			return act
		}, "acme.example", "builders", f.teamDIDKey, "bad_signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyTeamKeyAct(tc.act(t), tc.domain, tc.team, tc.key)
			if keyActReason(err) != tc.reason {
				t.Fatalf("err %v, want reason %s", err, tc.reason)
			}
		})
	}
}
