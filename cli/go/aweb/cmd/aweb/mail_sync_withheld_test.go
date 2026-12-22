package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// One mail that cannot be verified does not stop a person's mail (aweb-aegm.13):
// the sync reports it, withheld, and goes on to the next mail, live and in a
// fresh history read. A proxy at the server's public origin changes the body
// of one mail in every read, so the client's own verification refuses it; the
// signed payload is a separate string the proxy leaves alone.
func TestMailSyncWithholdsAnUnverifiableMailAndDeliversTheNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	const marker = "Tamper me"
	var backend string
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		request, err := http.NewRequestWithContext(r.Context(), r.Method, backend+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		request.Header.Del("Accept-Encoding")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			w.WriteHeader(response.StatusCode)
			flusher, _ := w.(http.Flusher)
			buffer := make([]byte, 4096)
			for {
				n, err := response.Body.Read(buffer)
				if n > 0 {
					_, _ = w.Write(buffer[:n])
					if flusher != nil {
						flusher.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var value any
		if json.Unmarshal(body, &value) == nil && replaceString(value, marker, "Tampered in transit") {
			body, _ = json.Marshal(value)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(body)
	})
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, _ := w.mailing(t, ctx)

	// The founder's teammate, as TestMailSyncWatchesAndSendsWithTheRetainedPerson
	// admits one.
	resolver := w.stack.TXTResolver()
	recipient := w.person.Person
	registry, err := registrysel.Client(resolver, recipient.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	address := recipient.Domain + "/recipient"
	if _, err := registry.RegisterAddressAt(ctx, recipient.RegistryURL, recipient.Domain, "recipient", recipient.StableID, recipient.DIDKey, w.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	admitted, err := addTeamMember(ctx, teamAddMemberRequest{
		Namespace: w.domain, Team: "admin", Name: "recipient", Address: address, DID: recipient.DIDKey,
		DIDAW: recipient.StableID, Global: true, Registry: w.pin,
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	recipientSelection := personTerminal(w.person)
	if _, err := executePersonInstallCert(ctx, recipientSelection, w.domain, "admin", admitted.CertificateID, w.pin, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, recipientSelection, w.stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}

	start := func() (*json.Encoder, func(func(mailSyncLine) bool) mailSyncLine, func()) {
		t.Helper()
		in, write := io.Pipe()
		out, publish := io.Pipe()
		lines := make(chan mailSyncLine, 64)
		done := make(chan error, 1)
		root := newRootCommand(publish, io.Discard)
		root.SetIn(in)
		root.SetArgs([]string{"mail", "sync", "--json", "--team", team, "--human", founder.ID, "--human-domain", founder.Domain})
		go func() {
			done <- root.ExecuteContext(ctx)
			_ = publish.Close()
		}()
		go func() {
			defer close(lines)
			dec := json.NewDecoder(out)
			for {
				var line mailSyncLine
				if dec.Decode(&line) != nil {
					return
				}
				lines <- line
			}
		}()
		await := func(predicate func(mailSyncLine) bool) mailSyncLine {
			t.Helper()
			timer := time.NewTimer(40 * time.Second)
			defer timer.Stop()
			for {
				select {
				case line, ok := <-lines:
					if !ok {
						t.Fatalf("mail sync ended before the expected line: %v", <-done)
					}
					if predicate(line) {
						return line
					}
				case <-timer.C:
					t.Fatal("mail sync did not produce the expected line")
				}
			}
		}
		finish := func() {
			t.Helper()
			_ = write.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			_ = out.Close()
		}
		return json.NewEncoder(write), await, finish
	}

	send, await, finish := start()
	await(func(line mailSyncLine) bool { return line.Type == "synced" })
	sent := func(id, body string) mailSyncLine {
		t.Helper()
		if err := send.Encode(mailSyncOp{Op: "send", ID: id, To: recipient.StableID, Subject: "Withheld " + id, Body: body}); err != nil {
			t.Fatal(err)
		}
		receipt := await(func(line mailSyncLine) bool { return line.ID == id })
		if receipt.Type != "sent" || receipt.MessageID == "" {
			t.Fatalf("send %s: %+v", id, receipt)
		}
		return receipt
	}
	isWithheld := func(id string) func(mailSyncLine) bool {
		return func(line mailSyncLine) bool { return line.Type == "withheld" && line.MessageID == id }
	}
	isMail := func(id string) func(mailSyncLine) bool {
		return func(line mailSyncLine) bool { return line.Mail != nil && line.Mail.MessageID == id }
	}

	bad := sent("bad", marker)
	withheld := await(isWithheld(bad.MessageID))
	if withheld.ConversationID != bad.ConversationID || withheld.Code != string(awid.Failed) || withheld.Mail != nil {
		t.Fatalf("the unverifiable mail was reported as %+v", withheld)
	}
	if at, err := time.Parse(time.RFC3339Nano, withheld.CreatedAt); err != nil || at.IsZero() {
		t.Fatalf("the withheld line's created_at is %q: %v", withheld.CreatedAt, err)
	}
	good := sent("good", "After the unverifiable one")
	row := await(isMail(good.MessageID)).Mail
	if row.VerificationStatus != awid.Verified || row.Body != "After the unverifiable one" {
		t.Fatalf("the next mail arrived as %+v", row)
	}
	await(func(line mailSyncLine) bool { return line.Type == "synced" })
	finish()

	// A fresh history read, which goes through the threads in its own order,
	// reports the same mail withheld, delivers the other, and completes.
	_, await, finish = start()
	var withheldAgain, deliveredAgain bool
	await(func(line mailSyncLine) bool {
		withheldAgain = withheldAgain || isWithheld(bad.MessageID)(line)
		deliveredAgain = deliveredAgain || isMail(good.MessageID)(line)
		if line.Mail != nil && line.Mail.MessageID == bad.MessageID {
			t.Fatalf("the history read delivered the unverifiable mail: %+v", line.Mail)
		}
		return line.Type == "synced"
	})
	if !withheldAgain || !deliveredAgain {
		t.Fatalf("history read: withheld %v, delivered %v", withheldAgain, deliveredAgain)
	}
	finish()
}

// replaceString replaces every string value equal to from, in maps and arrays.
func replaceString(value any, from, to string) bool {
	replaced := false
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if text, ok := child.(string); ok && text == from {
				node[key] = to
				replaced = true
				continue
			}
			replaced = replaceString(child, from, to) || replaced
		}
	case []any:
		for i, child := range node {
			if text, ok := child.(string); ok && text == from {
				node[i] = to
				replaced = true
				continue
			}
			replaced = replaceString(child, from, to) || replaced
		}
	}
	return replaced
}
