package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// Copied from aw's error report (cmd/aw/errors.go and root.go
// reportCLIError): a failed command's error goes to stderr, and under --json
// its envelope goes to stdout only when the command printed nothing, so a
// command that already printed its own output keeps it as the only document.

// cliErrorEnvelope is what --json prints for a failed command: the error's
// awid.ErrorDetail and its message.
type cliErrorEnvelope struct {
	Error cliErrorBody `json:"error"`
}

type cliErrorBody struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

func errorEnvelope(err error, message string) cliErrorEnvelope {
	detail := awid.DescribeError(err)
	return cliErrorEnvelope{Error: cliErrorBody{Code: detail.Code, Message: message, HTTPStatus: detail.HTTPStatus, Detail: detail.Detail, Reason: detail.Reason}}
}

// codedRefusalText says a coded server refusal in the server's own words: the
// refusal's raw text in msg becomes its detail message.
func codedRefusalText(err error, msg string) string {
	refusal, message, ok := awid.CodedRefusal(err)
	if !ok || !strings.Contains(msg, refusal) {
		return msg
	}
	return strings.Replace(msg, refusal, message, 1)
}

// reportCLIError reports a failed command: always on stderr, and under --json
// as one envelope on stdout unless the command already printed output.
func reportCLIError(stdout *trackedWriter, stderr io.Writer, err error, asJSON bool) error {
	msg := codedRefusalText(err, err.Error())
	// The message may carry a server's text: terminal controls are escaped,
	// as aw's writeCLIError does.
	fmt.Fprintln(stderr, termtext.Body(msg))
	if asJSON && !stdout.written {
		if werr := json.NewEncoder(stdout).Encode(errorEnvelope(err, msg)); werr != nil {
			return fmt.Errorf("write command output: %w; check the output destination and retry", werr)
		}
	}
	return nil
}

// reportRefusal keeps the exact machine envelope under --json. Human calls
// get the actionable message on stderr, as the ordinary error owner does.
func reportRefusal(stdout, stderr io.Writer, r *refusal, asJSON bool) error {
	if asJSON {
		return writeRefusal(stdout, r)
	}
	_, err := fmt.Fprintln(stderr, termtext.Body(r.message))
	return err
}

// trackedWriter is the stdout every command writes through, so the error
// report knows whether the command already printed its own output.
type trackedWriter struct {
	w       io.Writer
	written bool
}

func (t *trackedWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		t.written = true
	}
	return t.w.Write(p)
}
