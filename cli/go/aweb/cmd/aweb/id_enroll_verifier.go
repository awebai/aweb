package main

// interfaceVerifier is Bob's client for the public mailbox verifier interface
// (docs/id-certificates.md, "Mailbox verifier interface"): his own key starts
// a challenge for his exact request, the verifier mails a code to the invited
// address, Bob types it at his terminal, and the same key completes the
// challenge for the statement. Both calls are bare-key v2 identity requests
// signed by the request's subject key. The challenge id, never the code, is
// kept beside the request, so a run interrupted by an unavailable verifier
// asks for the code of the same challenge next time.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

const (
	mailboxChallenges = "/v1/mailbox-challenges"
	// A completion waits this long for the verifier's answer.
	mailboxCallTimeout = 30 * time.Second
	// The most digits a code may have; the verifier advertises its length.
	mailboxCodeMaxDigits = 64
)

// mailboxRetryDelays are the waits before each retry of a completion the
// verifier could not answer, with the same code.
var mailboxRetryDelays = []time.Duration{time.Second, 2 * time.Second}

type interfaceVerifier struct {
	readCode func(question string) (string, error)
	resolver awid.TXTResolver
	client   *http.Client
}

// keptChallenge is what a run keeps of a challenge it started.
type keptChallenge struct {
	Verifier    string `json:"verifier"`
	ChallengeID string `json:"challenge_id"`
	CodeDigits  int    `json:"code_digits"`
}

// verifierUnreachable is a call that was sent but got no answer: the
// verifier may or may not have acted on it. Any other error happened on
// Bob's side before or instead of sending, and is reported as itself.
type verifierUnreachable struct{ err error }

func (e *verifierUnreachable) Error() string { return e.err.Error() }
func (e *verifierUnreachable) Unwrap() error { return e.err }

// uncertain is an outcome that says nothing about the verifier's answer: no
// answer reached Bob, the verifier said it cannot answer now, or a front
// before it answered that the verifier did not (502 and 504 are a gateway's
// own answers, never the verifier's).
func uncertain(answer verifierAnswer, err error) bool {
	var unreachable *verifierUnreachable
	if err != nil {
		return errors.As(err, &unreachable)
	}
	switch answer.status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

type verifierAnswer struct {
	status int
	code   string
	body   []byte
}

func (v *interfaceVerifier) Statement(ctx context.Context, inv idInvitation, p *personSelection, request []byte) ([]byte, error) {
	decoded, err := awid.DecodeIDCertificateRequest(request)
	if err != nil {
		return nil, err
	}
	dir, err := awconfig.HumanRecordDir(p.Domain, p.ID)
	if err != nil {
		return nil, err
	}
	keptAt := filepath.Join(awconfig.IdentityRequestsDir(dir), decoded.RequestID()+".mailbox-challenge")
	r, err := selectPersonRequester(p, "", v.resolver)
	if err != nil {
		return nil, err
	}
	defer r.close()
	if r.didKey != decoded.SubjectKey() {
		return nil, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	fingerprint, err := awid.IDKeyFingerprint(r.didKey)
	if err != nil {
		return nil, err
	}
	call := func(target string, body any, description string) (verifierAnswer, error) {
		return v.call(ctx, r, target, body, description)
	}
	kept, err := loadKeptChallenge(keptAt, inv.Verifier)
	if err != nil {
		return nil, err
	}
	restarted := false
	for {
		if kept == nil {
			if kept, err = v.start(inv, request, call); err != nil {
				return nil, err
			}
			if err := saveKeptChallenge(keptAt, kept); err != nil {
				return nil, err
			}
		}
		code, err := v.askCode(inv, kept.CodeDigits, fingerprint)
		if err != nil {
			return nil, err
		}
		target := inv.Verifier + mailboxChallenges + "/" + url.PathEscape(kept.ChallengeID) + "/complete"
		answer, err := completeWithRetries(ctx, func() (verifierAnswer, error) {
			return call(target, map[string]string{"code": code}, "complete the mailbox check at "+inv.Verifier)
		})
		if uncertain(answer, err) {
			return nil, verifierUnavailable(inv, "could not complete your mailbox check; the code it mailed you stays valid until it expires")
		}
		if err != nil {
			return nil, err
		}
		switch {
		case answer.status == http.StatusOK:
			if err := os.Remove(keptAt); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			return answer.body, nil
		case answer.status == http.StatusConflict && answer.code == "code_wrong":
			fmt.Fprintln(personOutput(p), "That code is not the one the verifier mailed you.")
		case answer.code == "challenge_unknown" || answer.code == "challenge_expired" || answer.code == "attempts_exhausted":
			if err := os.Remove(keptAt); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			if restarted {
				return nil, refuse("mailbox_"+answer.code, "the verifier %s refused the new code too (%s); your request is kept, run `aweb id enroll` again", inv.Verifier, answer.code)
			}
			restarted, kept = true, nil
			fmt.Fprintf(personOutput(p), "The verifier no longer accepts that code (%s); it will mail you a new one.\n", answer.code)
		default:
			return nil, verifierRefusal(inv, answer)
		}
	}
}

// start asks the verifier to mail a code about the exact request.
func (v *interfaceVerifier) start(inv idInvitation, request []byte, call func(string, any, string) (verifierAnswer, error)) (*keptChallenge, error) {
	answer, err := call(inv.Verifier+mailboxChallenges, map[string]string{
		"issuer": inv.Issuer, "address": inv.Recipient, "request": base64.RawURLEncoding.EncodeToString(request),
	}, "ask "+inv.Verifier+" to mail a code to "+inv.Recipient)
	if uncertain(answer, err) {
		return nil, verifierUnavailable(inv, "could not mail a code now")
	}
	if err != nil {
		return nil, err
	}
	if answer.status != http.StatusAccepted {
		return nil, verifierRefusal(inv, answer)
	}
	var started struct {
		ChallengeID string `json:"challenge_id"`
		CodeDigits  int    `json:"code_digits"`
	}
	if json.Unmarshal(answer.body, &started) != nil || started.ChallengeID == "" ||
		started.CodeDigits < 1 || started.CodeDigits > mailboxCodeMaxDigits {
		return nil, refuse("mailbox_verifier_failed", "the verifier %s answered with an unreadable challenge", inv.Verifier)
	}
	return &keptChallenge{Verifier: inv.Verifier, ChallengeID: started.ChallengeID, CodeDigits: started.CodeDigits}, nil
}

// askCode reads the code at the terminal until it is exactly the advertised
// number of ASCII digits. The code stays text: leading zeros are kept.
func (v *interfaceVerifier) askCode(inv idInvitation, digits int, fingerprint string) (string, error) {
	question := fmt.Sprintf("Enter the %d-digit code %s mailed to %s; the mail names your key fingerprint %s: ", digits, inv.Verifier, inv.Recipient, fingerprint)
	for {
		typed, err := v.readCode(question)
		if err != nil {
			return "", fmt.Errorf("read the code: %w", err)
		}
		if code := strings.TrimSpace(typed); mailboxCodeShape(code, digits) {
			return code, nil
		}
		question = fmt.Sprintf("The code is exactly %d digits. Enter it again: ", digits)
	}
}

func mailboxCodeShape(code string, digits int) bool {
	if len(code) != digits {
		return false
	}
	for _, c := range []byte(code) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// completeWithRetries retries, with the same code and a bounded number of
// times, only a completion whose outcome is uncertain.
func completeWithRetries(ctx context.Context, complete func() (verifierAnswer, error)) (verifierAnswer, error) {
	answer, err := complete()
	for _, delay := range mailboxRetryDelays {
		if !uncertain(answer, err) {
			return answer, err
		}
		select {
		case <-ctx.Done():
			return verifierAnswer{}, ctx.Err()
		case <-time.After(delay):
		}
		answer, err = complete()
	}
	return answer, err
}

// call sends one bare-key v2 identity request: signed by the request's
// subject key, with an empty did_aw claim and no X-AWEB-DID-AW header.
func (v *interfaceVerifier) call(ctx context.Context, r *requester, target string, body any, description string) (verifierAnswer, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return verifierAnswer{}, err
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return verifierAnswer{}, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	sign := func(payload []byte, description string) (string, []byte, error) {
		return r.signer(description)(payload)
	}
	signature, payload, err := awid.SignRequestCredentialWithSigner(r.didKey, sign, http.MethodPost, parsed, "did_aw", "", timestamp, encoded, nil, description)
	if err != nil {
		return verifierAnswer{}, err
	}
	if err := ctx.Err(); err != nil {
		return verifierAnswer{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, mailboxCallTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(callCtx, http.MethodPost, parsed.String(), bytes.NewReader(encoded))
	if err != nil {
		return verifierAnswer{}, err
	}
	request.Header.Set("Authorization", "DIDKey "+r.didKey+" "+signature)
	request.Header.Set(awid.HeaderRequestTimestamp, timestamp)
	request.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString([]byte(payload)))
	request.Header.Set("Content-Type", "application/json")
	client := v.client
	if client == nil {
		client = awid.NewNoRedirectClient()
	}
	// Once sent, a failure is the verifier's uncertainty, unless Bob's own
	// run was cancelled.
	sent := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &verifierUnreachable{err: err}
	}
	response, err := awid.DoNoRedirect(client, request)
	if err != nil {
		return verifierAnswer{}, sent(err)
	}
	defer response.Body.Close()
	answer, err := awid.ReadAllBounded(response.Body, maxResponseBytes)
	if err != nil {
		return verifierAnswer{}, sent(err)
	}
	var refused struct {
		Code string `json:"code"`
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		_ = json.Unmarshal(answer, &refused)
	}
	return verifierAnswer{status: response.StatusCode, code: refused.Code, body: answer}, nil
}

func verifierRefusal(inv idInvitation, answer verifierAnswer) error {
	switch answer.code {
	case "throttled":
		var throttled struct {
			RetryAfter int `json:"retry_after"`
		}
		_ = json.Unmarshal(answer.body, &throttled)
		return refuse("mailbox_verifier_throttled", "the verifier %s asks you to wait %d seconds; your request is kept, run `aweb id enroll` again then", inv.Verifier, throttled.RetryAfter)
	case "":
		return refuse("mailbox_verifier_failed", "the verifier %s answered HTTP %d", inv.Verifier, answer.status)
	default:
		return refuse("mailbox_verifier_refused", "the verifier %s refused: %s (HTTP %d)", inv.Verifier, answer.code, answer.status)
	}
}

func loadKeptChallenge(path, verifier string) (*keptChallenge, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var kept keptChallenge
	if err := json.Unmarshal(raw, &kept); err != nil || kept.ChallengeID == "" || kept.Verifier != verifier ||
		kept.CodeDigits < 1 || kept.CodeDigits > mailboxCodeMaxDigits {
		// Not a challenge for this verifier: start a new one.
		return nil, nil
	}
	return &kept, nil
}

func saveKeptChallenge(path string, kept *keptChallenge) error {
	raw, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}
