package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/internal/custodypath"
)

// custodyHTTP is aw's local custody client (cli/go/cmd/aw/custody.go:979-1011):
// one JSON request to the resident's custody service over its Unix socket,
// after the socket path passes custodypath's ownership checks.
func custodyHTTP(ctx context.Context, socket, method, path string, in, out any) error {
	if err := custodypath.Check(socket); err != nil {
		return err
	}
	var body strings.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = *strings.NewReader(string(data))
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	req, err := http.NewRequestWithContext(ctx, method, "http://local"+path, &body)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("custody service returned %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
