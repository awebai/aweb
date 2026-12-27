package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// pointsVectors is the shared file of the points of a thread, which the
// app's tests read too.
type pointsVectors struct {
	Description string            `json:"description"`
	Rules       map[string]string `json:"rules"`
	Cases       []struct {
		Name  string `json:"name"`
		Rule  string `json:"rule"`
		Mails []struct {
			Kind string `json:"kind"`
			At   string `json:"at"`
			Body string `json:"body"`
		} `json:"mails"`
		Expect *struct {
			Total  int           `json:"total"`
			Done   int           `json:"done"`
			Points []threadPoint `json:"points"`
		} `json:"expect"`
	} `json:"cases"`
}

// Every case of the shared vectors: the client reads the list that the
// app's pin reads.
func TestPointsVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../../docs/vectors/points-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors pointsVectors
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("no cases")
	}
	person, agent, _, binding := stateWorld()
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if vectors.Rules[tc.Rule] == "" {
				t.Fatalf("rule %q is not in the file's rules", tc.Rule)
			}
			var rows []awid.InboxMessage
			for i, mail := range tc.Mails {
				if isUpdate := threadLineKey(mail.Body) == "points"; isUpdate != (mail.Kind == "points") {
					t.Fatalf("mail %d: kind %q, but its body is a points update: %v", i, mail.Kind, isUpdate)
				}
				row := plainMailOf(fmt.Sprintf("m%d", i), agent, person, mail.Body)
				row.CreatedAt = mail.At
				rows = append(rows, row)
			}
			got := matterOf("thread", rows, person.stableID, binding, agent).points
			if tc.Expect == nil {
				if got != nil {
					t.Fatalf("points %+v; want no list", got)
				}
				return
			}
			done := 0
			for _, point := range tc.Expect.Points {
				if point.Done {
					done++
				}
			}
			if tc.Expect.Total != len(tc.Expect.Points) || tc.Expect.Done != done {
				t.Fatalf("the case's counts %d and %d disagree with its points", tc.Expect.Total, tc.Expect.Done)
			}
			if !reflect.DeepEqual(got, tc.Expect.Points) {
				t.Fatalf("points %+v; want %+v", got, tc.Expect.Points)
			}
		})
	}
}

// Which part of a message is kit.
func TestKitPartOf(t *testing.T) {
	for _, tc := range []struct {
		name, text, want string
		ok               bool
	}{
		{"a body that starts with a tag", "  \n<p>Hi</p>", "  \n<p>Hi</p>", true},
		{"a body that starts with a byte order mark and a tag", "\ufeff<items boxes></items>", "\ufeff<items boxes></items>", true},
		{"words, then a block tag", "Two are open:\n\n<items boxes>", "<items boxes>", true},
		{"a block tag behind three spaces", "Hi\n   <card>x</card>", "   <card>x</card>", true},
		{"a block tag behind four spaces", "Hi\n    <card>x</card>", "", false},
		{"a tag that is not a block tag", "Hi\n<p>x</p>", "", false},
		{"a tag name that runs on", "Hi\n<itemsx>", "", false},
		{"a tag at the line's end", "Hi\n<items", "<items", true},
		{"a tag in a fence", "Hi\n```\n<items boxes>\n```", "", false},
		{"a longer fence that a shorter one does not close", "Hi\n````\n```\n<items boxes>\n````\n<card>", "<card>", true},
		{"a tilde fence that a backtick fence does not close", "~~~\n```\n<items>", "", false},
		{"CRLF lines", "Hi\r\n<items boxes>\r\n", "<items boxes>\r\n", true},
		{"prose", "Send it as `<items boxes>` with one `<item>` each.", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := kitPartOf(tc.text)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("kitPartOf(%q) = %q, %v; want %q, %v", tc.text, got, ok, tc.want, tc.ok)
			}
		})
	}
}

// The list of a kit, by the parse's rules.
func TestBoxedListOf(t *testing.T) {
	for _, tc := range []struct {
		name, kit string
		want      []threadPoint
	}{
		{"markup and white space in a name", "<items boxes><item meta=\"in review\">  The <b>sidebar</b>\n   counts a\tclosed thread </item></items>", []threadPoint{{"The sidebar counts a closed thread", false}}},
		{"a self-closing item", `<items boxes><item done/><item>Two</item></items>`, []threadPoint{{"", true}, {"Two", false}}},
		{"an item that is not closed", `<items boxes><item>One<item done>Two</items>`, []threadPoint{{"One", false}, {"Two", true}}},
		{"a list that is not closed", `<items boxes><item>One`, []threadPoint{{"One", false}}},
		{"an item under another tag of the list", `<items boxes><p><item>In a p</item></p></items>`, []threadPoint{{"In a p", false}}},
		{"a list after a paragraph that is not closed", `<p>Open paragraph<items boxes><item>One</item></items>`, []threadPoint{{"One", false}}},
		{"a list inside an open card", `<card><items boxes><item>One</item></items>`, nil},
		{"a script's text is not a list", `<script><items boxes><item>No</item></items></script>`, nil},
		{"an svg's content is dropped", `<items boxes><svg><item>Dropped</item></svg><item>Kept</item></items>`, []threadPoint{{"Kept", false}}},
		{"a comment is not a list", `<!-- <items boxes><item>No</item></items> -->`, nil},
		{"the first done wins", `<items boxes><item done="false" done>One</item></items>`, []threadPoint{{"One", false}}},
		{"an attribute that does not end", `<items boxes><item done="x>One</item></items>`, nil},
		{"references in a name", `<items boxes><item>Fish &amp; chips &#x2014; &euro;5 &nope;</item></items>`, []threadPoint{{"Fish & chips — €5 &nope;", false}}},
		{"a capital tag", `<ITEMS BOXES><ITEM DONE>One</ITEM></ITEMS>`, []threadPoint{{"One", true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := boxedListOf(tc.kit)
			if ok != (tc.want != nil) || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("boxedListOf = %+v, %v; want %+v", got, ok, tc.want)
			}
		})
	}
}

// The parse's limits: more start tags than the app parses draw no kit, and
// a tag deeper than the app keeps is not in the tree.
func TestBoxedListOfLimits(t *testing.T) {
	over := "<items boxes><item>One</item></items>" + strings.Repeat("<b></b>", kitStartTagLimit)
	if _, ok := boxedListOf(over); ok {
		t.Fatal("a kit with too many start tags gave a list")
	}
	under := "<items boxes><item>One</item></items>" + strings.Repeat("<b></b>", kitStartTagLimit-2)
	if _, ok := boxedListOf(under); !ok {
		t.Fatal("a kit at the limit gave no list")
	}
	deep := strings.Repeat("<div>", kitDepthLimit-1) + "<items boxes><item>Deep</item></items>"
	root, _ := parseKit(deep)
	if root == nil || len(root.children) != 1 {
		t.Fatalf("the deep kit has no single top node")
	}
	node, depth := root, 0
	for len(node.children) > 0 && node.children[0].tag != "" {
		node, depth = node.children[0], depth+1
	}
	if depth != kitDepthLimit {
		t.Fatalf("the tree is %d deep; want %d", depth, kitDepthLimit)
	}
}

// A long-form message by the app's wire, and the bodies that are not one.
func TestIsLongForm(t *testing.T) {
	page := "<p>Hi</p>"
	frame := func(plain, header, page string) string {
		return plain + "\n\n" + longFormMarker + "\n" + header + "\n" + page
	}
	header := func(bytes int, title string) string {
		return fmt.Sprintf(`{"html_bytes":%d,"title":%s,"type":"aweb.long-form","v":1}`, bytes, title)
	}
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"a long-form message", frame("Short.", header(len(page), `"Note"`), page), true},
		{"with no title", frame("Short.", header(len(page), "null"), page), true},
		{"a title with a quote", frame("Short.", header(len(page), `"A \"note\""`), page), true},
		{"a wrong byte count", frame("Short.", header(len(page)+1, `"Note"`), page), false},
		{"keys in another order", frame("Short.", `{"title":"Note","html_bytes":9,"type":"aweb.long-form","v":1}`, page), false},
		{"a header with spaces", frame("Short.", `{"html_bytes": 9,"title":"Note","type":"aweb.long-form","v":1}`, page), false},
		{"an escaped title", frame("Short.", header(len(page), `"\u004eote"`), page), false},
		{"an empty title", frame("Short.", header(len(page), `""`), page), false},
		{"no plain part", "\n\n" + longFormMarker + "\n" + header(len(page), "null") + "\n" + page, false},
		{"a plain part that ends with a line break", frame("Short.\n", header(len(page), "null"), page), false},
		{"another version", strings.Replace(frame("Short.", header(len(page), "null"), page), "v1:", "v2:", 1), false},
		{"no page", frame("Short.", header(1, "null"), ""), false},
		{"a plain message", "Hello.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLongForm(tc.body); got != tc.want {
				t.Fatalf("isLongForm = %v; want %v", got, tc.want)
			}
		})
	}
}

// The service's times compare in milliseconds, as JavaScript's Date does.
func TestStrictlyNewer(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"2026-12-21T10:00:02Z", "2026-12-21T10:00:01Z", true},
		{"2026-12-21T10:00:01.000900Z", "2026-12-21T10:00:01.000100Z", false},
		{"2026-12-21T10:00:01.001+00:00", "2026-12-21T10:00:01.000999Z", true},
		{"2026-12-21T10:00:01Z", "2026-12-21T10:00:01Z", false},
		{"", "2026-12-21T10:00:01Z", false},
		{"2026-12-21T10:00:01Z", "not a time", false},
	} {
		if got := strictlyNewer(tc.a, tc.b); got != tc.want {
			t.Errorf("strictlyNewer(%q, %q) = %v; want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
