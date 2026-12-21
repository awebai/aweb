package awid

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// The old-key envelopes of a pending person replacement match the hosted
// service's decision vectors byte for byte (Pilot, lost-key branch 0b3e212,
// backend/tests/decisions/test_old_key_envelope_vectors.py): the canonical
// payload, its header, and the Ed25519 signature by the old key.
func TestPersonReplaceEnvelopesMatchTheServiceVectors(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	const (
		didKey      = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
		timestamp   = "2026-12-21T10:00:00Z"
		aud         = "https://app.aweb.ai"
		instruction = "6f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b"
		replaced    = "did:aw:2Wq7Ckq1T1hcBDpRiXm7EA2bvP1F"
		replacement = "did:aw:3Xr8Dlr2U2idCEqSjYn8FB3cwQ2G"
	)
	cases := []struct {
		name      string
		envelope  PersonReplaceEnvelope
		path      string
		payload   string
		signature string
	}{
		{
			name:      "lookup",
			envelope:  PersonReplaceLookup(replaced),
			path:      "/api/v1/person-replacements/lookup",
			payload:   `{"aud":"https://app.aweb.ai","body_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","method":"POST","path":"/api/v1/person-replacements/lookup","replaced":"did:aw:2Wq7Ckq1T1hcBDpRiXm7EA2bvP1F","timestamp":"2026-12-21T10:00:00Z","type":"aweb.person-replace-lookup","v":1}`,
			signature: "hdR/lhqMXzfnkhYF5/IYO6h3eg1X11fkBYJM4FNahSIEch81AjZcW5Qi5eLKPDRiiMs83ZKxCtvpKTGl21r0AA",
		},
		{
			name:      "cancel",
			envelope:  PersonReplaceCancel(PersonReplacement{Instruction: instruction, Replaced: replaced, Replacement: replacement}),
			path:      "/api/v1/person-replacements/6f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b/cancel",
			payload:   `{"aud":"https://app.aweb.ai","body_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","instruction":"6f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b","method":"POST","path":"/api/v1/person-replacements/6f1e2d3c-4b5a-4978-8a6b-5c4d3e2f1a0b/cancel","replaced":"did:aw:2Wq7Ckq1T1hcBDpRiXm7EA2bvP1F","replacement":"did:aw:3Xr8Dlr2U2idCEqSjYn8FB3cwQ2G","timestamp":"2026-12-21T10:00:00Z","type":"aweb.person-replace-cancel","v":1}`,
			signature: "tbQAQ9lDmTOIE4j/rRBK4FHG5JbrnRhn8qlWINpufQMbSjf4i/0XXA2c7seu42SmJd5FkBMaUs1YhkyfBrl1CA",
		},
	}
	for _, c := range cases {
		if c.envelope.Path != c.path {
			t.Fatalf("%s: path %q, want %q", c.name, c.envelope.Path, c.path)
		}
		headers, payload, err := c.envelope.Sign(aud, timestamp, []byte("{}"), KeySigner(key))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if string(payload) != c.payload {
			t.Fatalf("%s: payload\n%s\nwant\n%s", c.name, payload, c.payload)
		}
		if got, want := headers[HeaderSignedPayload], base64.RawURLEncoding.EncodeToString([]byte(c.payload)); got != want {
			t.Fatalf("%s: %s %q, want %q", c.name, HeaderSignedPayload, got, want)
		}
		if got := headers[HeaderRequestTimestamp]; got != timestamp {
			t.Fatalf("%s: %s %q", c.name, HeaderRequestTimestamp, got)
		}
		if got, want := headers["Authorization"], "DIDKey "+didKey+" "+c.signature; got != want {
			t.Fatalf("%s: Authorization\n%s\nwant\n%s", c.name, got, want)
		}
	}
}
