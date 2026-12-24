package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	Code              string  `json:"code"`
	Message           string  `json:"message"`
	HTTPStatus        int     `json:"http_status,omitempty"`
	Detail            string  `json:"detail,omitempty"`
	Reason            string  `json:"reason,omitempty"`
	Classification    string  `json:"classification,omitempty"`
	RetryAfterSeconds *uint64 `json:"retry_after_seconds,omitempty"`
}

func errorEnvelope(err error, message string) cliErrorEnvelope {
	var ownerStatus *ownerIdentityStatusError
	if errors.As(err, &ownerStatus) {
		return cliErrorEnvelope{Error: cliErrorBody{
			Code: ownerStatus.code, Message: message, HTTPStatus: ownerStatus.httpStatus,
			RetryAfterSeconds: ownerStatus.retryAfterSeconds,
		}}
	}
	detail := awid.DescribeError(err)
	body := cliErrorBody{Code: detail.Code, Message: message, HTTPStatus: detail.HTTPStatus, Detail: detail.Detail, Reason: detail.Reason}
	var coded *codedError
	if errors.As(err, &coded) {
		body.Code = coded.code
	}
	var classified *classifiedError
	if errors.As(err, &classified) {
		body.Classification = classified.classification
	}
	if grant := awid.GrantRefusalCode(err); grant != "" {
		body.Code = grant
	}
	return cliErrorEnvelope{Error: body}
}

// registryUnavailable reports whether a registry read failed without an
// answer: the registry unreachable, overloaded or failing. Every other error is
// about what the registry answered, which the caller refuses. The registry
// client and its resolver give a status in two types; both count.
func registryUnavailable(err error) bool {
	if status, ok := awid.HTTPStatusCode(err); ok {
		return status >= 500 || status == http.StatusTooManyRequests
	}
	var transport *url.Error
	var network net.Error
	return errors.As(err, &transport) || errors.As(err, &network)
}

// plainRefusal is aw's (cli/go/cmd/aw/errors.go:97-109): a refusal by an
// aweb server or AWID registry told in a sentence for people. It wraps the
// refusal, so --json keeps its code, status and detail.
type plainRefusal struct {
	text string
	err  error
}

func (e *plainRefusal) Error() string { return e.text }

func (e *plainRefusal) Unwrap() error { return e.err }

// codedError names a refusal class for the --json error envelope, as aw's
// does (cmd/aw/errors.go codedError): the code is the stable contract, and the
// message and the error's other details are err's.
type codedError struct {
	code string
	err  error
}

func (e *codedError) Error() string { return e.err.Error() }

func (e *codedError) Unwrap() error { return e.err }

func withErrorCode(code string, err error) error {
	return &codedError{code: code, err: err}
}

// classifiedError gives an existing refusal an additive classification, as
// aw's does (cmd/aw/errors.go classifiedError).
type classifiedError struct {
	classification string
	err            error
}

func (e *classifiedError) Error() string { return e.err.Error() }

func (e *classifiedError) Unwrap() error { return e.err }

func withErrorClassification(classification string, err error) error {
	return &classifiedError{classification: classification, err: err}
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
	msg := notSignedInText(err, codedRefusalText(err, err.Error()))
	if grant := awid.GrantRefusalCode(err); grant != "" {
		msg = grantEndedText(grant, err)
	}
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

// grantEndedText is a grant refusal told as what it is (aweb-adyx.11.12): the
// code a seat stops on and the server's words, whatever request met it first.
// The context a caller wrapped around it, a recipient lookup's or its advice
// to retry or to use another address, cannot help a grant that ended, so it
// is dropped.
func grantEndedText(code string, err error) string {
	return code + ": " + awid.DescribeError(err).Detail
}

// errorCodeOf is the code a failed command reports under --json.
func errorCodeOf(err error) string {
	if err == nil {
		return ""
	}
	var typed *refusal
	if errors.As(err, &typed) {
		return typed.code
	}
	return errorEnvelope(err, "").Error.Code
}
