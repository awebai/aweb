package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// answeredAs gives the service's answers to answer before the reader has
// them: what a faulty or hostile service, or anything between it and the
// client, can do to a read.
type answeredAs func(path string, body []byte) []byte

func (answer answeredAs) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	body = answer(req.URL.Path, body)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}

// A mail read from a thread is Verified only when its signature names that
// thread. Found insecure (the fork team's report e0e32966 of 24 Dec, S1): the
// read of a thread asked the verifier with no thread, so a signed mail of
// another thread counted as Verified in the thread that was read.
func TestAMailIsVerifiedOnlyForTheThreadItsSignatureNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newTeamWorld(t, ctx)
	_, aliceKey, alice := member(t, ctx, w, "alice")
	bobHome, _, _ := member(t, ctx, w, "bob")
	// The reader is the client the commands read with: it knows the team.
	t.Setenv("HOME", canonicalDir(t))
	reader, _, err := newTeamClient(ctx, bobHome, "")
	if err != nil {
		t.Fatal(err)
	}
	bob := reader.Client

	read := func(t *testing.T, conversationID string) []awid.InboxMessage {
		t.Helper()
		page, err := bob.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return page.Messages
	}
	send := func(t *testing.T, subject string) *awid.SendMessageResponse {
		t.Helper()
		sent, err := alice.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "bob", Subject: subject, Body: "body of " + subject})
		if err != nil {
			t.Fatal(err)
		}
		return sent
	}
	asked, other := send(t, "asked"), send(t, "other")

	t.Run("its own thread", func(t *testing.T) {
		mails := read(t, asked.ConversationID)
		if len(mails) != 1 || mails[0].MessageID != asked.MessageID || mails[0].VerificationStatus != awid.Verified {
			t.Fatalf("the thread's own mail: %+v", mails)
		}
	})

	// through reads with answer between the service and the reader.
	through := func(t *testing.T, answer answeredAs) {
		t.Helper()
		original := bob.HTTPClient()
		t.Cleanup(func() { bob.SetHTTPClient(original) })
		bob.SetHTTPClient(&http.Client{Transport: answer})
	}

	t.Run("a mail of another thread", func(t *testing.T) {
		var page []byte
		through(t, func(_ string, body []byte) []byte { page = body; return body })
		if mails := read(t, other.ConversationID); len(mails) != 1 || mails[0].VerificationStatus != awid.Verified {
			t.Fatalf("the other thread, read as itself: %+v", mails)
		}
		through(t, func(path string, body []byte) []byte {
			if strings.HasSuffix(path, "/v1/messages/conversations/"+asked.ConversationID) {
				return page
			}
			return body
		})
		mails := read(t, asked.ConversationID)
		if len(mails) != 1 || mails[0].MessageID != other.MessageID {
			t.Fatalf("the replay did not reach the reader: %+v", mails)
		}
		if got := mails[0].VerificationStatus; got != awid.Failed {
			t.Fatalf("a mail signed for thread %s is %q in thread %s, want %q", other.ConversationID, got, asked.ConversationID, awid.Failed)
		}
	})

	t.Run("a mail whose signature names no thread", func(t *testing.T) {
		// The signed fields of a mail this sender's client makes, without the
		// thread: what a client older than signed threads sends. The service
		// takes it and gives it a thread of its own.
		var signed map[string]any
		if err := json.Unmarshal([]byte(read(t, asked.ConversationID)[0].SignedPayload), &signed); err != nil {
			t.Fatal(err)
		}
		delete(signed, "conversation_id")
		signed["message_id"] = newMessageID(t)
		signed["subject"], signed["body"] = "no thread", "signed for no thread"
		payload, err := awid.CanonicalJSONValue(signed)
		if err != nil {
			t.Fatal(err)
		}
		var sent awid.SendMessageResponse
		if err := alice.Post(ctx, "/v1/messages", map[string]any{
			"to_alias": "bob", "subject": signed["subject"], "body": signed["body"],
			"message_id": signed["message_id"], "timestamp": signed["timestamp"],
			"from_did":       signed["from_did"],
			"signature":      base64.RawStdEncoding.EncodeToString(ed25519.Sign(aliceKey, []byte(payload))),
			"signed_payload": payload,
		}, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.ConversationID == "" {
			t.Fatalf("the service gave the mail no thread: %+v", sent)
		}
		mails := read(t, sent.ConversationID)
		if len(mails) != 1 || mails[0].MessageID != sent.MessageID || mails[0].Body != "signed for no thread" {
			t.Fatalf("the thread of the mail: %+v", mails)
		}
		// docs/trust-model.md, "Plaintext signed display binding": it keeps
		// its own status, which is not Verified.
		if got := mails[0].VerificationStatus; got != awid.VerifiedLegacy {
			t.Fatalf("a mail whose signature names no thread is %q in thread %s, want %q", got, sent.ConversationID, awid.VerifiedLegacy)
		}
	})
}

// The mails that a thread's item carries as the evidence of its state are
// Verified only for that thread. Found insecure, the same defect in its
// second reader (the fork team's report e0e32966 of 24 Dec, S1): the item's
// mails were verified with no thread, so the signed question of another
// thread counted as Verified evidence of the thread that was read.
func TestThreadEvidenceIsVerifiedOnlyForItsThread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	w.asPerson(t, new(int))
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	ask := func(subject string) threadRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat.Root, "mail", "ask", "--subject", subject, "--body", "Which?", "--choice", "Yes").thread(t)
	}
	asked, other := ask("asked"), ask("other")
	reader, _, err := newTeamClient(ctx, seat, "")
	if err != nil {
		t.Fatal(err)
	}
	helper := reader.Client

	evidence := func(conversationID string) []awid.InboxMessage {
		t.Helper()
		item, err := helper.GetConversation(ctx, conversationID, true)
		if err != nil {
			t.Fatal(err)
		}
		if item.ConversationID != conversationID || item.StateEvidence == nil {
			t.Fatalf("the item of thread %s: %+v", conversationID, item)
		}
		return *item.StateEvidence
	}
	through := func(answer answeredAs) {
		original := helper.HTTPClient()
		t.Cleanup(func() { helper.SetHTTPClient(original) })
		helper.SetHTTPClient(&http.Client{Transport: answer})
	}

	if mails := evidence(asked.ConversationID); len(mails) != 1 || mails[0].MessageID != asked.MessageID || mails[0].VerificationStatus != awid.Verified {
		t.Fatalf("the thread's own evidence: %+v", mails)
	}
	var item map[string]json.RawMessage
	through(func(_ string, body []byte) []byte {
		if err := json.Unmarshal(body, &item); err != nil {
			t.Error(err)
		}
		return body
	})
	if mails := evidence(other.ConversationID); len(mails) != 1 || mails[0].VerificationStatus != awid.Verified {
		t.Fatalf("the other thread's evidence, read as its own: %+v", mails)
	}
	// The other thread's item under the asked thread's ID: its mails still
	// say, and are signed for, the other thread.
	if item["conversation_id"], err = json.Marshal(asked.ConversationID); err != nil {
		t.Fatal(err)
	}
	renamed, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	through(func(path string, body []byte) []byte {
		if strings.HasSuffix(path, "/v1/conversations/"+asked.ConversationID) {
			return renamed
		}
		return body
	})
	mails := evidence(asked.ConversationID)
	if len(mails) != 1 || mails[0].MessageID != other.MessageID {
		t.Fatalf("the other thread's question did not reach the reader: %+v", mails)
	}
	if got := mails[0].VerificationStatus; got != awid.Failed {
		t.Fatalf("a question signed for thread %s is %q as evidence of thread %s, want %q", other.ConversationID, got, asked.ConversationID, awid.Failed)
	}
}
