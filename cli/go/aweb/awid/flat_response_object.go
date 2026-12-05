package awid

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
)

// One bounded, duplicate-aware flat scalar parser serves the closed invitation
// replies. Null is permitted only for explicitly listed fields. No canonical
// HTTP layout is required, and signed-artifact codecs remain separate.
func flatResponseObject(body []byte, allowed, nullable []string) (map[string]any, bool) {
	if len(body) > MaxResponseSize || !utf8.Valid(body) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	values := map[string]any{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, false
		}
		name, ok := key.(string)
		if !ok || !slices.Contains(allowed, name) {
			return nil, false
		}
		if _, duplicate := values[name]; duplicate {
			return nil, false
		}
		value, err := d.Token()
		if err != nil {
			return nil, false
		}
		switch value.(type) {
		case string, json.Number:
			values[name] = value
		case nil:
			if !slices.Contains(nullable, name) {
				return nil, false
			}
			values[name] = nil
		default:
			return nil, false
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false
	}
	_, err = d.Token()
	if err != io.EOF {
		return nil, false
	}
	// The standard decoder replaces unpaired surrogate escapes. Validate with
	// the existing JCS dependency to refuse that loss before retaining fields.
	// The object is already flat/bounded; do not use the canonicalized output
	// or require canonical HTTP JSON formatting.
	_, err = jcs.Transform(body)
	return values, err == nil
}
