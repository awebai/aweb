package main

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// `mail show --json` and `mail sync` give a mail's act beside it, as it was
// signed, when its signature is known to be good.
func TestActBesideItsMail(t *testing.T) {
	update := map[string]any{"act": "update"}
	news := noticeMailOf(noticeOrdinary, noticeThread, "It builds.", awid.ThreadUpdate, awid.Verified)
	wrong := news
	wrong.SignedPayload = awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: news.FromDID, FromStableID: news.FromStableID,
		Type: "mail", MessageID: "another", ConversationID: noticeThread, ThreadAct: &awid.ThreadAct{Act: awid.ThreadUpdate}})
	unchecked := news
	unchecked.VerificationStatus = awid.VerificationStale
	failed := news
	failed.VerificationStatus = awid.Failed
	custodial := news
	custodial.VerificationStatus = awid.VerifiedCustodial
	for name, c := range map[string]struct {
		mail awid.InboxMessage
		want any
	}{
		"news":                           {news, update},
		"news of a hosted key":           {custodial, update},
		"a mail with no act":             {noticeMailOf(noticeOrdinary, noticeThread, "It builds.", "", awid.Verified), nil},
		"a payload of another mail":      {wrong, nil},
		"a signature not checked now":    {unchecked, nil},
		"a signature that does not hold": {failed, nil},
	} {
		raw, err := json.Marshal(mailThreadAnswer{shownMailsOf(&awid.InboxResponse{Messages: []awid.InboxMessage{c.mail}, HasMore: true}), threadState{}})
		if err != nil {
			t.Fatal(err)
		}
		var shown struct {
			Messages []map[string]any `json:"messages"`
			HasMore  bool             `json:"has_more"`
			Thread   map[string]any   `json:"thread"`
		}
		if err := json.Unmarshal(raw, &shown); err != nil {
			t.Fatal(err)
		}
		if mail := shown.Messages[0]; !reflect.DeepEqual(mail["thread_act"], c.want) || mail["message_id"] != noticeOrdinary || mail["signed_payload"] != c.mail.SignedPayload || !shown.HasMore || shown.Thread == nil {
			t.Errorf("%s, shown: %s; want the act %v", name, raw, c.want)
		}
		if c.mail.VerificationStatus == awid.VerificationStale || c.mail.VerificationStatus == awid.Failed {
			continue // mail sync prints no mail line for it (syncWithheldCode).
		}
		s, out, _ := testSync()
		s.deliver(c.mail)
		if lines := syncLinesOf(t, out); len(lines) != 1 || lines[0]["type"] != "mail" || !reflect.DeepEqual(lines[0]["thread_act"], c.want) {
			t.Errorf("%s, in sync: %v; want the act %v", name, lines, c.want)
		}
	}
	// A mail line has an act or a thread line, and never both.
	s, out, _ := testSync()
	s.deliver(news)
	s.deliver(quietMailAt(noticePrinted, noticeThread, "state: idle", 3))
	lines := syncLinesOf(t, out)
	if _, both := lines[0]["thread_line"]; both || !reflect.DeepEqual(lines[1]["thread_line"], map[string]any{"key": "state", "value": "idle"}) || lines[1]["thread_act"] != nil {
		t.Errorf("an act and a line: %v", lines)
	}
	if raw, err := json.Marshal(shownMailsOf(&awid.InboxResponse{})); err != nil || string(raw) != `{"messages":null,"has_more":false}` {
		t.Errorf("no mail: %s, %v", raw, err)
	}
}
