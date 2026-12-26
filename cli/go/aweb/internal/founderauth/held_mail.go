package founderauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// A held person's mail is read by the service, which runs their client, and
// comes here in their signed-in session (docs/mail-and-chat.md, "A held
// person's own computer"). Nothing here signs as the person, and no request
// here sends.

// KeyIsHeld reports whether selection is a person whose key their service
// holds, as their sign-in on this machine says. It takes no lock.
func KeyIsHeld(selection personlocal.Selection) bool {
	if selection.Kind != "hosted" {
		return false
	}
	s, err := readState(selection.Home)
	return err == nil && s.Person != nil && s.Person.Custody == CustodyService && s.Person.ID == selection.ID
}

// HeldMailThread is one thread of the person's mail in teamID, as `aweb mail
// show --conversation-id ID --newest N --json` gives it.
func (p *Profile) HeldMailThread(ctx context.Context, teamID, conversationID string, newest int, before string) (json.RawMessage, error) {
	query := url.Values{"newest": {strconv.Itoa(newest)}}
	if before != "" {
		query.Set("before", before)
	}
	path, err := p.teamPath(teamID, "/mail/threads/"+url.PathEscape(conversationID)+"?"+query.Encode())
	if err != nil {
		return nil, err
	}
	var answer json.RawMessage
	err = p.do(ctx, http.MethodGet, path, nil, false, &answer)
	if isCode(err, "not_found") {
		return nil, refusal("mail_not_found", "There is no such thread in your mail in "+teamID+", or no such mail in it.")
	}
	return answer, p.mailRefused(err, teamID)
}

// mailRefused names why the service gave no mail of teamID. One that has none
// of these routes answers no code of its own: it reads for the person in
// their browser only.
func (p *Profile) mailRefused(err error, teamID string) error {
	var refused *Error
	if errors.As(err, &refused) && refused.Status == http.StatusNotFound && refused.Code == "request_refused" {
		return refusal("service_custody", "The service holds your key, and it does not give your mail to a computer: read it in your browser, at "+p.state.Origin+".")
	}
	return notAMember(err, teamID)
}

// OpenHeldMail opens the person's mail in teamID as a stream of the lines of
// `aweb mail sync --json`, one to an event: what is newer than since, a
// cursor of an earlier synced line, or without one everything, each thread's
// mail only when mails is set. It reads after p is closed, until ctx ends.
func (p *Profile) OpenHeldMail(ctx context.Context, teamID, since string, mails bool) (*awid.SSEStream, error) {
	query := url.Values{}
	if since != "" {
		query.Set("since", since)
	} else if !mails {
		query.Set("recent", "0")
	}
	path, err := p.teamPath(teamID, "/mail/stream")
	if err != nil {
		return nil, err
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	req, err := p.signedRequest(ctx, http.MethodGet, path, nil, false)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	response, err := awid.DoNoRedirect(&http.Client{Transport: awid.NewSSETransport()}, req)
	if err != nil {
		return nil, p.unanswered(ctx, err)
	}
	if response.StatusCode != http.StatusOK {
		defer response.Body.Close()
		if _, err = p.answered(response); err == nil {
			err = refusal("mail_answer_invalid", "The service's answer is not a stream of your mail.")
		}
		return nil, p.mailRefused(err, teamID)
	}
	return awid.NewSSEStream(response.Body), nil
}

// HeldMailEnded is the refusal that the last line of a stream of selection's
// person gives as its code.
func HeldMailEnded(selection personlocal.Selection, teamID, code string) error {
	if !serviceCode.MatchString(code) {
		code = "request_refused"
	}
	return notAMember(&Error{Status: http.StatusConflict, Code: code, Login: selection.Command("login")}, teamID)
}

// MayComeBack reports whether a read that failed with err can succeed when it
// is asked again: the service was not reached, or could not read just now.
func MayComeBack(err error) bool {
	var refused *Error
	if !errors.As(err, &refused) {
		var none *unreachable
		return errors.As(err, &none)
	}
	switch refused.Code {
	case "read_failed", "mail_unavailable":
		return true
	}
	return refused.Status >= http.StatusInternalServerError || refused.Status == http.StatusRequestTimeout || refused.Status == http.StatusTooManyRequests
}
