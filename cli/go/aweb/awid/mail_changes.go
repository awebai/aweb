package awid

import (
	"context"
	"io"
	"time"
)

const mailChangeBytes = 1 << 20

// MailChange is a passive hint about an exact row. It carries no message
// content or authority to read the row.
type MailChange struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
	RecipientKey   string `json:"recipient_key"`
	Seq            int64  `json:"seq"`
	Cursor         string `json:"cursor"`
}

// OpenMailChanges opens the optional participant stream using this client's
// selected service and standing credential, resuming after an opaque cursor.
func (c *Client) OpenMailChanges(ctx context.Context, deadline time.Time, after string) (*SSEStream, error) {
	path := "/v1/messages/changes?deadline=" + urlQueryEscape(deadline.UTC().Format(time.RFC3339)) +
		"&after=" + urlQueryEscape(after)
	resp, err := c.openStream(ctx, path)
	if err != nil {
		return nil, err
	}
	stream := NewSSEStream(struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, mailChangeBytes), resp.Body})
	stream.GrantID = c.GrantID()
	return stream, nil
}
