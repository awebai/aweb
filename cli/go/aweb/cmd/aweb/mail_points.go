package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The points of a thread, read the way the app's pin reads them
// (docs/mail-and-chat.md, "Which list holds the thread's points"). The
// client's check of a resolve and the app's pin must never disagree on which
// points are open, so this file ports the app's reading, rule for rule:
// which part of a message is kit (kitPartOf), how the kit's HTML becomes a
// tree (parseKit), which list of that tree holds the points (boxedListOf),
// and which mail's list is the thread's (pinList). The cases are the points
// vectors in docs/vectors, which the app's tests read too.
//
// The port works on bytes where the app works on UTF-16 code units. Every
// delimiter it looks for is ASCII, so the two agree; the two lengths that
// count characters (a tag's or an attribute's name) count UTF-16 units. Both
// read the whole body: the app's 20,000-character cut is for drawing only.

<<<<<<< HEAD
// threadPoint is one point of a list with boxes (the app's document
// docs/mail-forms-v1.md of github.com/awebai/aweb-ui, branch reyero, "The
=======
// threadPoint is one point of a list with boxes (reyero.app-threads, "The
>>>>>>> origin/one-organisation
// points of a thread"): its name, and whether it is done.
type threadPoint struct {
	Name string
	Done bool
}

// jsSpace is the white space of JavaScript's trim and of `\s`.
func jsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff':
		return true
	}
	return r >= '\u2000' && r <= '\u200a'
}

func jsTrim(s string) string      { return strings.TrimFunc(s, jsSpace) }
func jsTrimStart(s string) string { return strings.TrimLeftFunc(s, jsSpace) }

// utf16Len is the length of s in UTF-16 code units, as JavaScript counts it.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// kitBlockStart are the tags that start the kit part of a message whose
// body does not start with a tag.
var kitBlockStart = map[string]bool{
	"items": true, "card": true, "row": true, "timeline": true,
<<<<<<< HEAD
	"callout": true, "chart": true, "diagram": true, "look": true, "table": true,
=======
	"callout": true, "chart": true, "diagram": true, "table": true,
>>>>>>> origin/one-organisation
}

// kitPartOf is the part of text that the app reads as kit: the whole text
// when it starts with a tag, after white space; else the text from the first
// line, outside a fenced code block, that starts with a block tag (up to
// three spaces, `<`, and one of kitBlockStart, then white space, `>`, `/` or
// the line's end). ok is false when text has no kit part. A Markdown message
// that names `<items boxes>` in a sentence or in inline code has none.
func kitPartOf(text string) (string, bool) {
	if strings.HasPrefix(jsTrimStart(text), "<") {
		return text, true
	}
	fence := ""
	offset := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		mark := fenceMarkOf(line)
		switch {
		case fence != "":
			if mark != "" && mark[0] == fence[0] && len(mark) >= len(fence) && jsTrim(line) == mark {
				fence = ""
			}
		case mark != "":
			fence = mark
		case kitBlockStart[blockTagOf(line)]:
			return text[offset:], true
		}
		offset += len(raw) + 1
	}
	return "", false
}

// leadingSpaces is the end of up to three spaces at the start of line, when
// what follows is no space: the app's `^ {0,3}`.
func leadingSpaces(line string) (int, bool) {
	i := 0
	for i < len(line) && i < 3 && line[i] == ' ' {
		i++
	}
	return i, i >= len(line) || line[i] != ' '
}

// fenceMarkOf is the fence that line opens or closes: up to three spaces,
// then three or more backticks or tildes.
func fenceMarkOf(line string) string {
	i, ok := leadingSpaces(line)
	if !ok || i >= len(line) || (line[i] != '`' && line[i] != '~') {
		return ""
	}
	j := i
	for j < len(line) && line[j] == line[i] {
		j++
	}
	if j-i < 3 {
		return ""
	}
	return line[i:j]
}

// blockTagOf is the tag, in lower case, that line starts with: up to three
// spaces, `<`, ASCII letters, then white space, `>`, `/` or the line's end.
func blockTagOf(line string) string {
	i, ok := leadingSpaces(line)
	if !ok || i >= len(line) || line[i] != '<' {
		return ""
	}
	j := i + 1
	for j < len(line) && isASCIILetter(int(line[j])) {
		j++
	}
	if j == i+1 {
		return ""
	}
	if j < len(line) {
		r, _ := utf8.DecodeRuneInString(line[j:])
		if !jsSpace(r) && r != '>' && r != '/' {
			return ""
		}
	}
	return lowerASCII(line[i+1 : j])
}

func isASCIILetter(c int) bool {
	lower := c | 32
	return c >= 0 && lower >= 'a' && lower <= 'z'
}

func isASCIIDigit(c int) bool { return c >= '0' && c <= '9' }

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// kitNode is a node of the app's kit tree: an element, or a text when tag
// is empty. Of the attributes, it keeps only the two that a list of points
// reads, as the app's allowlist keeps them: `boxes` on `<items>` and `done`
// on `<item>`.
type kitNode struct {
	tag      string
	text     string
	attrs    map[string]string
	children []*kitNode
}

const (
	kitStartTagLimit = 10_000
	kitDepthLimit    = 64
	kitNameLimit     = 32
	kitRefNameLimit  = 8
)

func setOf(names ...string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}

var (
	kitRawTextDrop  = setOf("script", "style", "iframe", "noscript", "template", "xmp", "noembed", "noframes")
	kitDropContent  = setOf("script", "style", "iframe", "object", "svg", "math", "noscript", "template", "xmp", "noembed", "noframes", "plaintext")
	kitVoidTags     = setOf("br", "hr", "img", "area", "base", "basefont", "bgsound", "col", "embed", "frame", "image", "input", "keygen", "link", "meta", "param", "source", "track", "wbr")
<<<<<<< HEAD
	kitClosesP      = setOf("p", "h3", "h4", "pre", "blockquote", "hr", "ul", "ol", "li", "table", "details", "card", "row", "stat", "items", "item", "timeline", "at", "callout", "chart", "diagram", "look", "div", "section", "article", "header", "footer", "h1", "h2")
	kitPStops       = setOf("table", "td", "th", "card", "callout", "details")
	kitLiStops      = setOf("ul", "ol", "table", "td", "th", "card", "callout")
	kitItemStops    = setOf("items", "card", "table", "look")
=======
	kitClosesP      = setOf("p", "h3", "h4", "pre", "blockquote", "hr", "ul", "ol", "li", "table", "details", "card", "row", "stat", "items", "item", "timeline", "at", "callout", "chart", "diagram", "div", "section", "article", "header", "footer", "h1", "h2")
	kitPStops       = setOf("table", "td", "th", "card", "callout", "details")
	kitLiStops      = setOf("ul", "ol", "table", "td", "th", "card", "callout")
	kitItemStops    = setOf("items", "card", "table")
>>>>>>> origin/one-organisation
	kitAtStops      = setOf("timeline", "card", "table")
	kitDiagramStops = setOf("diagram")
	kitChartStops   = setOf("chart")
	kitTableStops   = setOf("table")
	kitNoStop       = setOf()
	kitTableParts   = setOf("thead", "tbody", "tr", "td", "th")
	kitTableSection = setOf("thead", "tbody")
	kitRowCells     = setOf("td", "th")
	kitRowStops     = setOf("tr", "table")
	// kitKeptAttr is the one attribute of a tag that a list of points reads.
	kitKeptAttr = map[string]string{"items": "boxes", "item": "done"}
)

// kitParser is the app's parseKitHtml, for the tree's shape, the two
// attributes and the text.
type kitParser struct {
	h        string
	end      int
	root     *kitNode
	stack    []*kitNode
	starts   int
	over     bool
	dropping string
	depth    int
}

// parseKit is the kit tree of source. ok is false when source has more than
// kitStartTagLimit start tags: then the app draws no kit, and reads no list.
func parseKit(source string) (*kitNode, bool) {
	h := strings.ReplaceAll(strings.ReplaceAll(source, "\r\n", "\n"), "\r", "\n")
	p := &kitParser{h: h, end: len(h), root: &kitNode{tag: "root"}}
	p.stack = []*kitNode{p.root}
	index := 0
	for index < p.end && !p.over {
		at := strings.IndexByte(h[index:], '<')
		if at < 0 {
			p.pushText(h[index:])
			break
		}
		at += index
		if at > index {
			p.pushText(h[index:at])
		}
		index = p.handleTag(at)
	}
	if p.over {
		return nil, false
	}
	return p.root, true
}

func (p *kitParser) charAt(i int) int {
	if i < 0 || i >= p.end {
		return -1
	}
	return int(p.h[i])
}

func kitIsSpace(c int) bool   { return c == ' ' || c == '\t' || c == '\n' || c == '\f' }
func kitIsNameEnd(c int) bool { return kitIsSpace(c) || c == '/' || c == '>' }

func (p *kitParser) current() *kitNode { return p.stack[len(p.stack)-1] }

func (p *kitParser) findOpen(targets, stops map[string]bool) int {
	for i := len(p.stack) - 1; i >= 1; i-- {
		tag := p.stack[i].tag
		if targets[tag] {
			return i
		}
		if stops[tag] {
			return -1
		}
	}
	return -1
}

func (p *kitParser) popTo(i int) {
	if i >= 1 {
		p.stack = p.stack[:i]
	}
}

func (p *kitParser) closeTag(tag string, stops map[string]bool) {
	if i := p.findOpen(setOf(tag), stops); i != -1 {
		p.popTo(i)
	}
}

func (p *kitParser) pushText(raw string) {
	if p.dropping != "" || raw == "" {
		return
	}
	value := strings.ReplaceAll(decodeKitReferences(raw), "\x00", "")
	if value == "" {
		return
	}
	parent := p.current()
	if n := len(parent.children); n > 0 && parent.children[n-1].tag == "" {
		parent.children[n-1].text += value
		return
	}
	parent.children = append(parent.children, &kitNode{text: value})
}

func (p *kitParser) nameAt(from int) int {
	i := from
	for i < p.end && !kitIsNameEnd(p.charAt(i)) {
		i++
	}
	return i
}

func (p *kitParser) nameOf(from, to int) string {
	if utf16Len(p.h[from:to]) > kitNameLimit {
		return "?"
	}
	return lowerASCII(p.h[from:to])
}

func (p *kitParser) skipSpace(from int) int {
	i := from
	for i < p.end && kitIsSpace(p.charAt(i)) {
		i++
	}
	return i
}

// attributes reads the attributes of a tag from `from`, as readAttributes
// does: end is past the tag, and ok is false when the tag does not end. With
// keep, it records the attribute that kitKeptAttr names for tag, its first
// occurrence, with its references decoded.
func (p *kitParser) attributes(tag string, from int, keep bool) (end int, attrs map[string]string, selfClosing, ok bool) {
	kept := kitKeptAttr[tag]
	i := from
	for {
		i = p.skipSpace(i)
		if i >= p.end {
			return 0, nil, false, false
		}
		c := p.charAt(i)
		if c == '>' {
			return i + 1, attrs, false, true
		}
		if c == '/' {
			if p.charAt(i+1) == '>' {
				return i + 2, attrs, true, true
			}
			i++
			continue
		}
		nameStart := i
		i++
		for i < p.end && !kitIsNameEnd(p.charAt(i)) && p.charAt(i) != '=' {
			i++
		}
		name := ""
		if utf16Len(p.h[nameStart:i]) <= kitNameLimit {
			name = lowerASCII(p.h[nameStart:i])
		}
		i = p.skipSpace(i)
		value := ""
		if p.charAt(i) == '=' {
			i = p.skipSpace(i + 1)
			if i >= p.end {
				return 0, nil, false, false
			}
			quote := p.charAt(i)
			if quote == '"' || quote == '\'' {
				closeAt := strings.IndexByte(p.h[i+1:], byte(quote))
				if closeAt < 0 {
					return 0, nil, false, false
				}
				closeAt += i + 1
				value = p.h[i+1 : closeAt]
				i = closeAt + 1
			} else if quote != '>' {
				start := i
				for i < p.end && !kitIsSpace(p.charAt(i)) && p.charAt(i) != '>' {
					i++
				}
				value = p.h[start:i]
			}
		}
		if keep && kept != "" && name == kept {
			if attrs == nil {
				attrs = map[string]string{}
			}
			if _, seen := attrs[name]; !seen {
				attrs[name] = strings.ReplaceAll(decodeKitReferences(value), "\x00", "")
			}
		}
	}
}

func (p *kitParser) untilClose(from int) int {
	if from > p.end {
		return p.end
	}
	if i := strings.IndexByte(p.h[from:], '>'); i >= 0 {
		return from + i + 1
	}
	return p.end
}

func (p *kitParser) commentEnd(from int) int {
	if p.charAt(from) == '>' {
		return from + 1
	}
	if from <= p.end && strings.HasPrefix(p.h[from:], "->") {
		return from + 2
	}
	i := from
	for {
		if i > p.end {
			return p.end
		}
		dashes := strings.Index(p.h[i:], "--")
		if dashes < 0 {
			return p.end
		}
		dashes += i
		if p.charAt(dashes+2) == '>' {
			return dashes + 3
		}
		if p.charAt(dashes+2) == '!' && p.charAt(dashes+3) == '>' {
			return dashes + 4
		}
		i = dashes + 1
	}
}

func (p *kitParser) rawTextEnd(name string, from int) int {
	i := from
	for {
		if i > p.end {
			return p.end
		}
		closeAt := strings.Index(p.h[i:], "</")
		if closeAt < 0 {
			return p.end
		}
		closeAt += i
		after := closeAt + 2 + len(name)
		if after < p.end && kitIsNameEnd(p.charAt(after)) && lowerASCII(p.h[closeAt+2:after]) == name {
			if next, _, _, ok := p.attributes("", after, false); ok {
				return next
			}
			return p.end
		}
		i = closeAt + 2
	}
}

func (p *kitParser) handleStartTag(name string, attrs map[string]string, selfClosing bool) {
	p.starts++
	if p.starts > kitStartTagLimit {
		p.over = true
		return
	}
	if p.dropping != "" {
		if name == p.dropping && !selfClosing {
			p.depth++
		}
		return
	}
	if kitRawTextDrop[name] || name == "plaintext" {
		return
	}
	if kitDropContent[name] {
		if !selfClosing {
			p.dropping, p.depth = name, 1
		}
		return
	}
	if name == "img" {
		return
	}
	if kitVoidTags[name] {
		if name == "br" || name == "hr" {
			p.current().children = append(p.current().children, &kitNode{tag: name})
		}
		return
	}
	if kitClosesP[name] {
		p.closeTag("p", kitPStops)
	}
	switch name {
	case "li":
		p.closeTag("li", kitLiStops)
	case "item":
		p.closeTag("item", kitItemStops)
	case "at":
		p.closeTag("at", kitAtStops)
	case "point":
		p.closeTag("point", kitChartStops)
	case "edge", "node", "group":
		p.closeTag("edge", kitDiagramStops)
		p.closeTag("node", kitDiagramStops)
	case "a":
		p.closeTag("a", kitNoStop)
	}
	if kitTableParts[name] {
		if tableIndex := p.findOpen(kitTableStops, kitNoStop); tableIndex != -1 {
			switch {
			case kitTableSection[name]:
				p.popTo(tableIndex + 1)
			case name == "tr":
				if section := p.findOpen(kitTableSection, kitTableStops); section != -1 {
					p.popTo(section + 1)
				} else {
					p.popTo(tableIndex + 1)
				}
			case kitRowCells[name]:
				if cell := p.findOpen(kitRowCells, kitRowStops); cell != -1 {
					p.popTo(cell)
				}
			}
		}
	}
	node := &kitNode{tag: name, attrs: attrs}
	if len(p.stack)-1 >= kitDepthLimit {
		return
	}
	p.current().children = append(p.current().children, node)
	if !selfClosing {
		p.stack = append(p.stack, node)
	}
}

func (p *kitParser) handleEndTag(name string) {
	if p.dropping != "" {
		if name == p.dropping {
			p.depth--
			if p.depth == 0 {
				p.dropping = ""
			}
		}
		return
	}
	if kitVoidTags[name] || kitDropContent[name] {
		return
	}
	stops := kitNoStop
	if name != "table" && kitTableParts[name] {
		stops = kitTableStops
	}
	p.closeTag(name, stops)
}

func (p *kitParser) handleTag(at int) int {
	next := p.charAt(at + 1)
	switch {
	case next == '!':
		if strings.HasPrefix(p.h[at:], "<!--") {
			return p.commentEnd(at + 4)
		}
		return p.untilClose(at + 2)
	case next == '?':
		return p.untilClose(at + 1)
	case next == '/':
		first := p.charAt(at + 2)
		if at+2 >= p.end {
			p.pushText("</")
			return p.end
		}
		if first == '>' {
			return at + 3
		}
		if !isASCIILetter(first) {
			return p.untilClose(at + 2)
		}
		nameEnd := p.nameAt(at + 2)
		closeAfter, _, _, ok := p.attributes("", nameEnd, false)
		if !ok {
			return p.end
		}
		p.handleEndTag(p.nameOf(at+2, nameEnd))
		return closeAfter
	case isASCIILetter(next):
		nameEnd := p.nameAt(at + 1)
		name := p.nameOf(at+1, nameEnd)
		end, attrs, selfClosing, ok := p.attributes(name, nameEnd, true)
		if !ok {
			return p.end
		}
		wasDropping := p.dropping != ""
		p.handleStartTag(name, attrs, selfClosing)
		if !wasDropping && name == "plaintext" {
			return p.end
		}
		if kitRawTextDrop[name] {
			return p.rawTextEnd(name, end)
		}
		return end
	}
	p.pushText("<")
	return at + 1
}

// boxedListOf is the list of points of kit, as the app's pinCandidateOf
// reads it: the LAST `<items>` with a `boxes` attribute among the top-level
// nodes of the kit tree (a list nested in another tag is not read) that has
// at least one `<item>`. A list with no `<item>` is no list: an earlier
// top-level list of the same kit counts then. Its `<item>`s are every item
// under it, through other tags, but not through a nested `<items>`. Every
// item counts, also past 40. ok is false when kit holds no such list.
func boxedListOf(kit string) (points []threadPoint, ok bool) {
	root, parsed := parseKit(kit)
	if !parsed {
		return nil, false
	}
	for i := len(root.children) - 1; i >= 0; i-- {
		node := root.children[i]
		if node.tag != "items" {
			continue
		}
		if _, boxes := node.attrs["boxes"]; !boxes {
			continue
		}
		items := kitItemsOf(node)
		if len(items) == 0 {
			continue
		}
		points = make([]threadPoint, 0, len(items))
		for _, item := range items {
			points = append(points, threadPoint{Name: kitItemName(item), Done: kitItemDone(item)})
		}
		return points, true
	}
	return nil, false
}

func kitItemsOf(list *kitNode) []*kitNode {
	var out []*kitNode
	var walk func(*kitNode)
	walk = func(parent *kitNode) {
		for _, child := range parent.children {
			if child.tag == "" || kitDropContent[child.tag] || child.tag == "img" || child.tag == "items" {
				continue
			}
			if child.tag == "item" {
				out = append(out, child)
			}
			walk(child)
		}
	}
	walk(list)
	return out
}

// kitItemDone reports whether item is done: it has `done`, and its value,
// trimmed at both ends, is not "false" in any letter case.
func kitItemDone(item *kitNode) bool {
	value, has := item.attrs["done"]
	return has && strings.ToLower(jsTrim(value)) != "false"
}

// kitItemName is an item's text, outside items nested in it, with each run
// of white space made one space. Only this client shows it, in a refusal.
func kitItemName(item *kitNode) string {
	var b strings.Builder
	var walk func(*kitNode)
	walk = func(node *kitNode) {
		for _, child := range node.children {
			switch child.tag {
			case "":
				b.WriteString(child.text)
			case "item", "items":
			default:
				walk(child)
			}
		}
	}
	walk(item)
	return strings.Join(strings.Fields(b.String()), " ")
}

// pointsUpdateList is the list part of a `points: ` update: every line after
// the first, with the white space at both ends taken off. ok is false when it
// is empty.
func pointsUpdateList(body string) (string, bool) {
	from := strings.ReplaceAll(jsTrimStart(body), "\r\n", "\n")
	_, rest, found := strings.Cut(from, "\n")
	if !found {
		return "", false
	}
	rest = jsTrim(rest)
	return rest, rest != ""
}

// messageListOf is the list of points of an agent's message body, or ok
// false: a long-form message holds none, and else the list is read from the
// body's kit part.
func messageListOf(body string) ([]threadPoint, bool) {
	if isLongForm(body) {
		return nil, false
	}
	kit, ok := kitPartOf(body)
	if !ok {
		return nil, false
	}
	return boxedListOf(kit)
}

// updateListOf is the list of points of a `points: ` update, or ok false.
func updateListOf(body string) ([]threadPoint, bool) {
	list, ok := pointsUpdateList(body)
	if !ok {
		return nil, false
	}
	kit, ok := kitPartOf(list)
	if !ok {
		return nil, false
	}
	return boxedListOf(kit)
}

// listAt is a list of points and the time of the mail that holds it.
type listAt struct {
	points []threadPoint
	at     string
}

// pinList is the thread's list, as the app's pin chooses it from the newest
// message with a list and the newest update with a list: the message only
// when it is newer than the update by at least a millisecond, else the
// update. ok is false when neither exists.
func pinList(message, update *listAt) ([]threadPoint, bool) {
	switch {
	case message != nil && update != nil:
		if strictlyNewer(message.at, update.at) {
			return message.points, true
		}
		return update.points, true
	case update != nil:
		return update.points, true
	case message != nil:
		return message.points, true
	}
	return nil, false
}

// strictlyNewer compares two of the service's times in milliseconds, as
// JavaScript's Date does; a time that does not parse is never newer.
func strictlyNewer(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	return errA == nil && errB == nil && ta.UnixMilli() > tb.UnixMilli()
}

// The long-form wire of the app (one message with a plain part and an HTML
// version): the app draws such a message from its HTML, and its pin reads
// no list in it.
const (
	longFormMarkerFamily = "--- aweb long-form v"
	longFormMarker       = "--- aweb long-form v1: the HTML version of this message follows; open it in an aweb app ---"
	longFormPlainBytes   = 60_000
	longFormHTMLBytes    = 524_288
	longFormTitleBytes   = 256
)

// isLongForm reports whether body is a long-form message, by the app's
// profileOf: the plain part, an empty line, the marker, a header of
// canonical JSON, and the HTML.
func isLongForm(body string) bool {
	at := strings.Index(body, longFormMarkerFamily)
	if at < 3 || body[at-2:at] != "\n\n" {
		return false
	}
	plain := body[:at-2]
	if strings.HasSuffix(plain, "\n") || !utf8.ValidString(plain) || hasControlOutsideTabLfCr(plain) || len(plain) > longFormPlainBytes {
		return false
	}
	if !strings.HasPrefix(body[at:], longFormMarker+"\n") {
		return false
	}
	headerStart := at + len(longFormMarker) + 1
	headerLen := strings.IndexByte(body[headerStart:], '\n')
	if headerLen < 0 {
		return false
	}
	headerEnd := headerStart + headerLen
	page := body[headerEnd+1:]
	if page == "" || !utf8.ValidString(page) || hasControlOutsideTabLfCr(page) {
		return false
	}
	return longFormHeaderOK(body[headerStart:headerEnd], page)
}

func hasControlOutsideTabLfCr(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			return true
		}
	}
	return false
}

// longFormHeaderOK reports whether line is the canonical header of page:
// exactly `{"html_bytes":N,"title":T,"type":"aweb.long-form","v":1}`, with N
// the page's UTF-8 length and T null or a valid title.
func longFormHeaderOK(line, page string) bool {
	var header struct {
		HTMLBytes json.Number `json:"html_bytes"`
		Title     *string     `json:"title"`
	}
	decoder := json.NewDecoder(strings.NewReader(line))
	decoder.UseNumber()
	if err := decoder.Decode(&header); err != nil {
		return false
	}
	bytes, err := strconv.Atoi(header.HTMLBytes.String())
	if err != nil || bytes < 1 || bytes > longFormHTMLBytes || bytes != len(page) {
		return false
	}
	title := "null"
	if header.Title != nil {
		if !validLongFormTitle(*header.Title) {
			return false
		}
		title = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(*header.Title) + `"`
	}
	return line == `{"html_bytes":`+strconv.Itoa(bytes)+`,"title":`+title+`,"type":"aweb.long-form","v":1}`
}

func validLongFormTitle(title string) bool {
	if len(title) < 1 || len(title) > longFormTitleBytes || !utf8.ValidString(title) {
		return false
	}
	for _, r := range title {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}

// decodeKitReferences is the app's decodeReferences: numeric references,
// and the named references of HTML 4, with or without a closing `;` for a
// numeric one and always with it for a named one.
func decodeKitReferences(text string) string {
	at := strings.IndexByte(text, '&')
	if at < 0 {
		return text
	}
	var out strings.Builder
	from := 0
	for at >= 0 {
		value, end, ok := readKitReference(text, at)
		if !ok {
			next := strings.IndexByte(text[at+1:], '&')
			if next < 0 {
				break
			}
			at += 1 + next
			continue
		}
		out.WriteString(text[from:at])
		out.WriteString(value)
		from = end
		next := strings.IndexByte(text[from:], '&')
		if next < 0 {
			break
		}
		at = from + next
	}
	out.WriteString(text[from:])
	return out.String()
}

func readKitReference(text string, at int) (string, int, bool) {
	charAt := func(i int) int {
		if i < 0 || i >= len(text) {
			return -1
		}
		return int(text[i])
	}
	i := at + 1
	if charAt(i) == '#' {
		i++
		hex := charAt(i)|32 == 'x' && charAt(i) >= 0
		if hex {
			i++
		}
		first := i
		value := 0
		for ; i < len(text); i++ {
			digit := kitDigitOf(charAt(i), hex)
			if digit < 0 {
				break
			}
			base := 10
			if hex {
				base = 16
			}
			value = min(value*base+digit, 0x110000)
		}
		if i == first {
			return "", 0, false
		}
		if charAt(i) == ';' {
			i++
		}
		return kitNumeric(value), i, true
	}
	first := i
	for i < len(text) && i-first <= kitRefNameLimit {
		c := charAt(i)
		if !isASCIILetter(c) && !isASCIIDigit(c) {
			break
		}
		i++
	}
	if i == first || charAt(i) != ';' {
		return "", 0, false
	}
	code, known := kitNamedReferences[text[first:i]]
	if !known {
		return "", 0, false
	}
	return string(rune(code)), i + 1, true
}

func kitDigitOf(c int, hex bool) int {
	if isASCIIDigit(c) {
		return c - '0'
	}
	lower := c | 32
	if hex && c >= 0 && lower >= 'a' && lower <= 'f' {
		return lower - 87
	}
	return -1
}

var kitWindows1252 = map[int]rune{
	0x80: 0x20ac, 0x82: 0x201a, 0x83: 0x0192, 0x84: 0x201e, 0x85: 0x2026, 0x86: 0x2020, 0x87: 0x2021,
	0x88: 0x02c6, 0x89: 0x2030, 0x8a: 0x0160, 0x8b: 0x2039, 0x8c: 0x0152, 0x8e: 0x017d, 0x91: 0x2018,
	0x92: 0x2019, 0x93: 0x201c, 0x94: 0x201d, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014, 0x98: 0x02dc,
	0x99: 0x2122, 0x9a: 0x0161, 0x9b: 0x203a, 0x9c: 0x0153, 0x9e: 0x017e, 0x9f: 0x0178,
}

func kitNumeric(value int) string {
	if value == 0 || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff) {
		return "\ufffd"
	}
	if r, ok := kitWindows1252[value]; ok {
		return string(r)
	}
	return string(rune(value))
}

var kitNamedReferences = func() map[string]int {
	const (
		latin1 = "nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest " +
			"Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig " +
			"agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml"
		greekCapitals      = "Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho"
		greekCapitalsAfter = "Sigma Tau Upsilon Phi Chi Psi Omega"
		greekSmall         = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigmaf sigma tau upsilon phi chi psi omega"
		others             = "quot 34 amp 38 apos 39 lt 60 gt 62 OElig 338 oelig 339 Scaron 352 scaron 353 Yuml 376 fnof 402 circ 710 tilde 732 thetasym 977 upsih 978 piv 982 " +
			"ensp 8194 emsp 8195 thinsp 8201 zwnj 8204 zwj 8205 lrm 8206 rlm 8207 ndash 8211 mdash 8212 lsquo 8216 rsquo 8217 sbquo 8218 ldquo 8220 rdquo 8221 bdquo 8222 " +
			"dagger 8224 Dagger 8225 bull 8226 hellip 8230 permil 8240 prime 8242 Prime 8243 lsaquo 8249 rsaquo 8250 oline 8254 frasl 8260 euro 8364 " +
			"image 8465 weierp 8472 real 8476 trade 8482 alefsym 8501 larr 8592 uarr 8593 rarr 8594 darr 8595 harr 8596 crarr 8629 lArr 8656 uArr 8657 rArr 8658 dArr 8659 hArr 8660 " +
			"forall 8704 part 8706 exist 8707 empty 8709 nabla 8711 isin 8712 notin 8713 ni 8715 prod 8719 sum 8721 minus 8722 lowast 8727 radic 8730 prop 8733 infin 8734 ang 8736 " +
			"and 8743 or 8744 cap 8745 cup 8746 int 8747 there4 8756 sim 8764 cong 8773 asymp 8776 ne 8800 equiv 8801 le 8804 ge 8805 sub 8834 sup 8835 nsub 8836 sube 8838 supe 8839 " +
			"oplus 8853 otimes 8855 perp 8869 sdot 8901 lceil 8968 rceil 8969 lfloor 8970 rfloor 8971 lang 10216 rang 10217 loz 9674 spades 9824 clubs 9827 hearts 9829 diams 9830"
	)
	table := map[string]int{}
	run := func(names string, first int) {
		for i, name := range strings.Split(names, " ") {
			table[name] = first + i
		}
	}
	run(latin1, 160)
	run(greekCapitals, 913)
	run(greekCapitalsAfter, 931)
	run(greekSmall, 945)
	pairs := strings.Split(others, " ")
	for i := 0; i+1 < len(pairs); i += 2 {
		code, _ := strconv.Atoi(pairs[i+1])
		table[pairs[i]] = code
	}
	return table
}()
