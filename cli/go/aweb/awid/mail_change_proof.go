package awid

import (
	"context"
	"time"
)

// OpenMailChanges opts in to the disposable person mail change stream. Wait
// for ready before reconciling at startup and after each reconnect. Each
// mail_change gives a message ID and conversation ID to check against signed
// history. Callers should apply a verified ID once.
func (c *Client) OpenMailChanges(ctx context.Context, deadline time.Time) (*SSEStream, error) {
	path := "/v1/messages/changes?deadline=" + urlQueryEscape(deadline.UTC().Format(time.RFC3339))
	resp, err := c.openStream(ctx, path)
	if err != nil {
		return nil, err
	}
	return NewSSEStream(resp.Body), nil
}
