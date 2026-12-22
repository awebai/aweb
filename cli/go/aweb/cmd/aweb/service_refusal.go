package main

import (
	"encoding/json"
	"strings"

	"github.com/awebai/aw/aweb/internal/termtext"
)

// serviceRefusalText is what a hosted refusal tells a person to do, when its
// body carries it (aweb-aehl). A refusal is its code plus, for the few a
// person must act on, a sentence (`message`) and the page to act on (`page`),
// as the hosted service writes them (aweb-cloud route_answers.Refused). The
// sentence is printed as written, and the page after it unless the sentence
// holds it already. A body with no sentence gives "", and the caller says
// what it says without one.
func serviceRefusalText(body []byte) string {
	var answer struct {
		Message string `json:"message"`
		Page    string `json:"page"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	message, page := termtext.Line(strings.TrimSpace(answer.Message)), termtext.Line(strings.TrimSpace(answer.Page))
	if message == "" {
		return ""
	}
	if page != "" && !strings.Contains(message, page) {
		return message + "\n" + page
	}
	return message
}
