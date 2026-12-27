package main

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

func newMailCommand() *cobra.Command {
	mail := &cobra.Command{Use: "mail", Short: "Send and read your team's mail"}
	mail.AddCommand(newMailShowCmd())
	mail.AddCommand(newMailReplyCmd())
	mail.AddCommand(newMailDraftCmd())
	mail.AddCommand(newMailSendCmd())
	mail.AddCommand(newMailStateCmd())
	mail.AddCommand(newMailSyncCmd())
	mail.AddCommand(newMailServeCmd())
	mail.AddCommand(newMailInboxCmd())
	mail.AddCommand(newMailThreadsCmd())
	mail.AddCommand(newMailAckCmd())
	mail.AddCommand(newMailAskCmd())
	mail.AddCommand(newMailAnswerCmd())
	mail.AddCommand(newMailAnsweredCmd())
	mail.AddCommand(newMailWithdrawCmd())
	mail.AddCommand(newMailResolveCmd(false))
	mail.AddCommand(newMailResolveCmd(true))
	return mail
}

// newMailShowCmd is aw's `mail show` (cli/go/cmd/aw/mail.go:952-1040): one
// exact message by --message-id, or a conversation by --conversation-id,
// windowed by --limit from its oldest message or --newest from its end, or
// from before one of its messages with --before, to read on. It
// reads with the team client and decrypts with the home's own keys. With
// --envelope, the one exact message is exported for `aweb verify` as aw
// exports it: its original signed bytes and adjacent ID presentation.
func newMailShowCmd() *cobra.Command {
	var messageID, conversationID, before, human, humanDomain string
	var envelope bool
	var limit, newest int
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show an exact mail message, or a mail conversation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			messageID, conversationID = strings.TrimSpace(messageID), strings.TrimSpace(conversationID)
			if conversationID == "" && messageID == "" {
				return errors.New("missing required flag: --conversation-id or --message-id")
			}
			if conversationID != "" && messageID != "" {
				return errors.New("--conversation-id and --message-id are mutually exclusive")
			}
			if envelope && messageID == "" {
				return errors.New("--envelope exports one exact message: pass --message-id")
			}
			if cmd.Flags().Changed("newest") {
				if newest < 1 {
					return errors.New("--newest must be 1 or more")
				}
				if messageID != "" {
					return errors.New("--newest windows a conversation: pass --conversation-id")
				}
				if cmd.Flags().Changed("limit") {
					return errors.New("--newest and --limit are mutually exclusive")
				}
			}
			before = strings.TrimSpace(before)
			if before != "" && !cmd.Flags().Changed("newest") {
				return errors.New("--before reads on from a message: pass --newest N with it")
			}
			if held, err := heldMailOf(cmd); err != nil {
				return err
			} else if held != nil {
				return held.runShow(cmd, conversationID, newest, before)
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			defer c.Close()
			if messageID != "" {
				resp, err := c.Message(ctx, messageID)
				if err != nil {
					return fmt.Errorf("show message %s: %w", messageID, err)
				}
				if envelope {
					export, err := exportMailEnvelope(resp.Messages, messageID)
					if err != nil {
						return err
					}
					return json.NewEncoder(cmd.OutOrStdout()).Encode(export)
				}
				return printOutput(cmd, shownMailsOf(resp), func(any) string { return formatMailShowResponse(resp, "", mailSelectionOf(cmd)) })
			}
			// A program's JSON has every question of the thread, and so its whole
			// mail; the text of the newest mails has what it shows.
			read := threadAnswer
			if flag := cmd.Flag("json"); newest > 0 && (flag == nil || flag.Value.String() != "true") {
				read = newestAnswer
			}
			answer, notice, err := read(ctx, c, conversationID, limit, newest, before)
			if err != nil {
				return err
			}
			resp, state := answer.read, answer.Thread
			// The text carries the notice inline; JSON stays a clean document,
			// so the notice goes to stderr, as aw's does.
			if flag := cmd.Flag("json"); flag != nil && flag.Value.String() == "true" && notice != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), strings.TrimSpace(notice))
			}
			personID := ""
			if hasAnyThreadLine(resp.Messages) {
				personID = c.threadPersonID(ctx)
			}
			// A mail is left out of the text only when it counts as a line of
			// this thread (lineCounts); --json keeps every mail.
			isLine := threadLines(personID, state.partyPair(), c.identity())
			return printOutput(cmd, answer, func(any) string {
				visible := *resp
				visible.Messages = filterVisibleMessages(resp.Messages, isLine)
				return formatMailShowResponse(&visible, notice, mailSelectionOf(cmd)) + formatThreadState(state)
			})
		},
	}
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "Mail conversation to inspect")
	cmd.Flags().StringVar(&messageID, "message-id", "", "Exact message to show")
	cmd.Flags().BoolVar(&envelope, "envelope", false, "With --message-id, export the message's original signed envelope and ID presentation for aweb verify")
	cmd.Flags().IntVar(&limit, "limit", 200, "For --conversation-id, max messages from the OLDEST end; exact --message-id reads are not windowed")
	cmd.Flags().IntVar(&newest, "newest", 0, "For --conversation-id, show the newest N messages of the whole conversation, oldest first; has_more says whether older messages exist. Not with --limit")
	cmd.Flags().StringVar(&before, "before", "", "With --newest, show the N messages before this message of the conversation, to read on from the oldest one shown")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

// threadAnswer is the answer of `aweb mail show --conversation-id`: the mail
// of showConversation, and the thread's state without a parent that closes a
// loop.
func threadAnswer(ctx context.Context, c messaging, conversationID string, limit, newest int, before string) (mailThreadAnswer, string, error) {
	resp, state, notice, err := showConversation(ctx, c, conversationID, limit, newest, before)
	if err != nil {
		return mailThreadAnswer{}, "", err
	}
	return withoutLoop(ctx, c, conversationID, resp, state), notice, nil
}

// newestAnswer is threadAnswer for the newest mails with only what its text
// shows: those mails, and the state by the thread's row (threadStateOfRow),
// which has its last question. The row is read after the mails, so that the
// state never calls a question open beside the mail that closes it. It reads
// the whole thread when the row does not settle the state.
func newestAnswer(ctx context.Context, c messaging, conversationID string, limit, newest int, before string) (mailThreadAnswer, string, error) {
	if !conversationUUID.MatchString(conversationID) {
		return threadAnswer(ctx, c, conversationID, limit, newest, before)
	}
	resp, err := readNewest(ctx, c, conversationID, newest, before)
	if err != nil {
		return mailThreadAnswer{}, "", err
	}
	state, ok := threadStateOfRow(ctx, c, conversationID)
	if !ok {
		return threadAnswer(ctx, c, conversationID, limit, newest, before)
	}
	return withoutLoop(ctx, c, conversationID, resp, state), mailNewestNotice(resp, before != ""), nil
}

// withoutLoop is the answer without a parent that closes a loop.
func withoutLoop(ctx context.Context, c messaging, conversationID string, resp *awid.InboxResponse, state threadState) mailThreadAnswer {
	if loop, _ := walkThreadParents(ctx, c, conversationID, state.ParentConversationID, nil, parentByRow); loop {
		state.dropLoopParent()
	}
	return mailThreadAnswer{shownMailsOf(resp), state}
}

// readNewest is the newest mails of a conversation, or the newest before the
// mail before, oldest first. It reads from the end no further than they go.
func readNewest(ctx context.Context, c messaging, conversationID string, newest int, before string) (*awid.InboxResponse, error) {
	params := awid.MailConversationParams{ConversationID: conversationID, Limit: newest, Order: "desc", KeepUndecryptable: true}
	if before != "" {
		params.Limit = max(newest+1, checkedNewestPage)
	}
	params.Limit = min(params.Limit, mailSyncThreadPage)
	var rows []awid.InboxMessage // newest first
	start := 0                   // of the window, after before
	for {
		page, err := c.MailConversationWithParams(ctx, params)
		if err != nil {
			return nil, mailShowConversationError(err, conversationID)
		}
		rows = append(rows, page.Messages...)
		if before != "" {
			start = 1 + slices.IndexFunc(rows, func(m awid.InboxMessage) bool { return m.MessageID == before })
		}
		found := before == "" || start > 0
		if found && len(rows)-start >= newest || !page.HasMore {
			if !found {
				return nil, mailNotInThread(before, conversationID)
			}
			window := rows[start:min(start+newest, len(rows))]
			more := page.HasMore || start+len(window) < len(rows)
			slices.Reverse(window)
			return &awid.InboxResponse{Messages: window, HasMore: more}, nil
		}
		next := strings.TrimSpace(page.NextCursor)
		if next == "" || next == params.Cursor {
			return nil, errors.New("mail conversation: invalid continuation")
		}
		params.Cursor = next
	}
}

func mailNotInThread(before, conversationID string) error {
	return withErrorCode(codeMailNotInThread, fmt.Errorf("--before %s is not a message of conversation %s", before, conversationID))
}

// codeMailNotInThread is the code of a --before that names no mail of the
// thread.
const codeMailNotInThread = "mail_not_found_in_thread"

// showConversation returns the requested window and the state of the whole thread.
func showConversation(ctx context.Context, c messaging, conversationID string, limit, newest int, before string) (*awid.InboxResponse, threadState, string, error) {
	state := threadState{Questions: []threadQuestion{}}
	if newest > 0 {
		// The thread-state read supplies both the full state and the newest window.
		messages, state, err := readThread(ctx, c, conversationID, nil)
		if err != nil {
			return nil, state, "", err
		}
		if messages == nil {
			messages = []awid.InboxMessage{}
		}
		end := len(messages)
		if before != "" {
			end = slices.IndexFunc(messages, func(m awid.InboxMessage) bool { return m.MessageID == before })
			if end < 0 {
				return nil, state, "", mailNotInThread(before, conversationID)
			}
		}
		start := max(0, end-newest)
		resp := &awid.InboxResponse{Messages: messages[start:end], HasMore: start > 0}
		return resp, state, mailNewestNotice(resp, before != ""), nil
	}
	resp, err := c.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: limit, KeepUndecryptable: true})
	if err != nil {
		return nil, state, "", mailShowConversationError(err, conversationID)
	}
	if len(resp.Messages) > 0 {
		// The window may leave out what closed a question: the state is of the
		// window and of what comes after it.
		if !conversationUUID.MatchString(conversationID) {
			state.Unknown = usage("%q is not a conversation ID", conversationID).Error()
		} else if messages, err := readOn(ctx, c, conversationID, resp); err != nil {
			state.Unknown = err.Error()
		} else {
			state = stateOfThread(ctx, c, conversationID, messages, nil)
		}
	}
	return resp, state, mailWindowNotice(len(resp.Messages), resp.HasMore), nil
}

// mailShowConversationError is aw's (cli/go/cmd/aw/helpers.go:1708-1721).
func mailShowConversationError(err error, conversationID string) error {
	code, ok := awid.HTTPStatusCode(err)
	if !ok || code != 404 {
		return err
	}
	detail := httpErrorDetail(err)
	if strings.Contains(strings.ToLower(detail), "legacy mail without a conversation") {
		return fmt.Errorf("%s. Show it with: aweb mail show --message-id %s", detail, conversationID)
	}
	if detail != "" && !strings.EqualFold(detail, "Conversation not found") {
		return fmt.Errorf("%s: %s", detail, conversationID)
	}
	return fmt.Errorf("mail conversation not found: %s", conversationID)
}

// httpErrorDetail is aw's (cli/go/cmd/aw/helpers.go:1690-1706): the
// server's error detail, or its whole body.
func httpErrorDetail(err error) string {
	body, ok := awid.HTTPErrorBody(err)
	if !ok {
		return ""
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	var envelope struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &envelope) == nil && strings.TrimSpace(envelope.Detail) != "" {
		return strings.TrimSpace(envelope.Detail)
	}
	return body
}

// mailWindowNotice says that the oldest-end window left newer mail out. The
// service says whether it did (has_more), so a read never guesses.
func mailWindowNotice(returned int, hasMore bool) string {
	if !hasMore {
		return ""
	}
	return fmt.Sprintf(
		"  NOTE: this is the OLDEST %d; newer messages exist and are not shown.\n"+
			"  Re-run with --newest N for the newest N of the whole conversation, and --before to read on.",
		returned,
	)
}

// mailNewestNotice says that the window omits older mail and how to read on
// from it.
func mailNewestNotice(shown *awid.InboxResponse, readingOn bool) string {
	if !shown.HasMore || len(shown.Messages) == 0 {
		return ""
	}
	next := "  Read on with --newest N --before " + shown.Messages[0].MessageID + "."
	if readingOn {
		return "  NOTE: older messages are not shown.\n" + next
	}
	return fmt.Sprintf("  NOTE: these are the NEWEST %d messages; older ones are not shown.\n%s", len(shown.Messages), next)
}

// selectedTeam is the root --team selection, or "" for the home's active team.
func selectedTeam(cmd *cobra.Command) string {
	if flag := cmd.Flag("team"); flag != nil {
		return strings.TrimSpace(flag.Value.String())
	}
	return ""
}

func commandContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

// keyUse is what a command needs of the home's encryption keys.
type keyUse int

const (
	// keysUnused reads no keys: a new plaintext thread, as in aw.
	keysUnused keyUse = iota
	// keysForReading opens what the command reads, and lets a continuation
	// inherit its conversation's encryption.
	keysForReading
	// keysForSending is an explicit --e2ee: as for reading, except that an
	// assertion for another identity binding is left for prepareToEncrypt to
	// re-sign, as aw does.
	keysForSending
)

// newMessagingClient is the team client for the selected home and team, with
// the home's own keys set as use asks. The keys are read before the client
// and their assertion is checked among the client's local checks, so every
// local credential check runs before the team-key reconfirmation.
func newMessagingClient(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	m, err := buildMessagingClient(ctx, cmd, use, newTeamClient)
	return m.namingHeldPersons(cmd.ErrOrStderr(), "Note: "), err
}

// heldPersonNotice says that the service of recipient can read a mail.
func heldPersonNotice(prefix, recipient string) string {
	return fmt.Sprintf("%sthe service that holds %s's encryption key can read this mail.\n", prefix, termtext.Line(recipient))
}

// namingHeldPersons makes m say on w, before it sends an encrypted mail to a
// person whose key a service holds, that this service can read the mail
// (docs/e2e-messaging-contract.md, "Mail with a person").
func (m messaging) namingHeldPersons(w io.Writer, prefix string) messaging {
	if m.Client != nil {
		m.Client.Client.SetHeldPersonNotice(func(recipient string) {
			_, _ = io.WriteString(w, heldPersonNotice(prefix, recipient))
		})
	}
	return m
}

// newContinuationClient is newMessagingClient for a command that continues
// an existing conversation, which a rotated global identity may continue
// signed by its current key alone (continuationTeamClient).
func newContinuationClient(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	m, err := buildMessagingClient(ctx, cmd, use, continuationTeamClient)
	return m.namingHeldPersons(cmd.ErrOrStderr(), "Note: "), err
}

func buildMessagingClient(ctx context.Context, cmd *cobra.Command, use keyUse, build func(context.Context, standinghome.Home, string, ...localCheck) (*aweb.Client, standinghome.Service, error)) (messaging, error) {
	if p, err := actingPerson(cmd); err != nil {
		return messaging{}, err
	} else if p != nil {
		return newPersonMessaging(ctx, cmd, p)
	}
	home, err := selectedMessagingHome(cmd)
	if err != nil {
		return messaging{}, err
	}
	if home.State == standinghome.StateGrantSeat {
		// A seat holds no keyring: it would encrypt and decrypt through its
		// resident's custody, never with keys of its own.
		c, seat, err := grantSeat(ctx, home, selectedTeam(cmd))
		if err != nil {
			return messaging{}, err
		}
		return seatMessaging(c, seat, home), nil
	}
	var keys *standinghome.EncryptionKey
	keyring := false
	if use != keysUnused {
		if keys, keyring, err = loadReadKeys(cmd, home, use == keysForReading); err != nil {
			return messaging{}, err
		}
	}
	c, service, err := build(ctx, home, selectedTeam(cmd), func(signingDID, stableID string) error {
		err := verifyReadKey(cmd, keys, signingDID, stableID)
		if use == keysForSending && shouldRefreshEncryptionKeyForIdentityBinding(err) {
			return nil
		}
		return err
	})
	if err != nil {
		return messaging{}, err
	}
	configureE2EEForRead(c, home, keyring, keys)
	if home.Source == standinghome.SourceAgentDirectory {
		// Nobody named the agent, and a person may stand here.
		if err := writeActingAsAgentHere(cmd.ErrOrStderr(), actingVerb(cmd), service); err != nil {
			return messaging{}, err
		}
	}
	m := messaging{Client: c, Keys: keys, Service: service, Home: home, personCache: &personIDCache{}, parentStatus: &parentStatus{}}
	m.maybeRenewEncryptionKey(ctx, cmd.ErrOrStderr())
	return m, nil
}

// writeActingAsAgentHere says as which agent, the one of this directory, a
// command acts.
func writeActingAsAgentHere(w io.Writer, verb string, s standinghome.Service) error {
	_, err := fmt.Fprintf(w, "%s as %s in %s, the agent of this directory.\n", verb, termtext.Line(s.Alias), s.Team)
	return err
}

// seatMessaging is the messaging client of a grant seat.
func seatMessaging(c *aweb.Client, seat standinghome.GrantSeat, home standinghome.Home) messaging {
	return messaging{Client: c, Service: seat.Service, Home: home, seatPerson: seatOfPerson(seat), seatReadsOnly: seatReadsOnly(seat), personCache: &personIDCache{}, parentStatus: &parentStatus{}}
}

// messaging is a team client with the home's keys set, the keys, nil when the
// home has none or the command reads none, and the checked service binding
// the client was built for. For a person (newPersonMessaging) there is no
// home and no keys, person is the command's signing session and standing the
// client's member standing source, which signs through that session.
type messaging struct {
	*aweb.Client
	Keys    *standinghome.EncryptionKey
	Service standinghome.Service
	Home    standinghome.Home
	person  *humanSigningSession
	// personKeys are the person's derived encryption keys (person_keys.go).
	personKeys  *personKeys
	standing    *teamStandingSource
	personCache *personIDCache
	// seatPerson: the client is a grant seat whose subject is a person, so
	// the reader of a thread is that person (seatOfPerson).
	seatPerson bool
	// seatReadsOnly: that seat names no custody, so it sends nothing
	// (errReadingSeat).
	seatReadsOnly bool
	// renewable: the seat is one that its reader may give a new grant
	// (mailReader).
	renewable bool
	// parentStatus is the status evidence of this command's parent checks.
	parentStatus *parentStatus
}

// readsAsPerson says whether the reader of a thread is a person: by their own
// custody, or by a grant seat of theirs.
func (m messaging) readsAsPerson() bool { return m.person != nil || m.seatPerson }

// Close ends a person's signing session, wiping their unlocked key; a
// standing home's client holds nothing to close.
func (m messaging) Close() {
	if m.person != nil {
		m.person.close()
	}
}

// describeMail names, for a person, what a mail command's signatures are
// for, as aw's setHumanMailOperation does
// (cmd/aw/human_participation.go:440-446): the recipient, the subject and the
// body's digest. Other commands keep their command path, and a selected
// custody, which shows no signature, needs no name for one.
func (m messaging) describeMail(recipient, subject, body string) {
	if m.person != nil {
		sum := sha256.Sum256([]byte(body))
		m.person.operation = fmt.Sprintf("mail to %q; subject %q; body sha256 %.12x", recipient, subject, sum)
	}
}

// validatePublishedEncryptionKey is aw's (cli/go/cmd/aw/id_encryption_key.go):
// a published assertion valid now for this identity, not hosted custody for
// this self-custodial home, and naming the local active key.
func validatePublishedEncryptionKey(assertion *awid.EncryptionKeyAssertion, did, stableID, activeKeyID string) error {
	if assertion == nil {
		return errors.New("no encryption key is published")
	}
	// Signature verification also recomputes the key ID from the public key.
	if err := awid.VerifyEncryptionKeyAssertion(assertion, strings.TrimSpace(did), strings.TrimSpace(stableID), time.Now().UTC()); err != nil {
		return err
	}
	if strings.TrimSpace(assertion.Custody) == awid.EncryptionKeyCustodyHosted {
		return errors.New("published encryption key has hosted custody for a self-custodial identity")
	}
	if assertion.EncryptionKeyID != strings.TrimSpace(activeKeyID) {
		return errors.New("published encryption key does not match the local active key")
	}
	return nil
}

// loadReadKeys reads the home's active encryption key, and whether the home
// has a keyring at all. With no keyring, nothing is decrypted, and a message
// that is encrypted says so itself: aw warns on every read. With a valid
// keyring that names no active key, its retained keys still open stored mail
// by the wrap's key ID, and a reading command warns, as aw does; a command
// that will set up the key does not. A keyring that is present but
// whose files are missing, linked or wrong is refused
// (cli/go/cmd/aw/mail.go:621-650).
func loadReadKeys(cmd *cobra.Command, home standinghome.Home, warn bool) (active *standinghome.EncryptionKey, keyring bool, err error) {
	if _, err := os.Lstat(filepath.Join(home.Root, standinghome.KeyringFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	key, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if errors.Is(err, standinghome.ErrNoActiveEncryptionKey) {
		if warn {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: E2E decryption unavailable: %s has no active encryption key\n", home.Root)
		}
		return nil, true, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("read the home's encryption keys: %w", err)
	}
	return &key, true, nil
}

// verifyReadKey checks the active key's assertion, its signature and its
// identity and stable ID, for the identity the team client was checked for,
// before any network use. A registered identity is its stable ID: an
// assertion that an earlier signing key of it signed still opens its mail,
// and a send signs it again first (docs/e2e-messaging-contract.md, "Key Loss
// And Rotation"). It is checked as of just before its expiry, so an
// expired key still opens stored mail (docs/e2e-messaging-contract.md:223-230,
// 256-268).
func verifyReadKey(cmd *cobra.Command, active *standinghome.EncryptionKey, signingDID, stableID string) error {
	if active == nil {
		return nil
	}
	now := time.Now().UTC()
	if expiry, err := time.Parse(time.RFC3339Nano, active.Assertion.ExpiresAt); err == nil && !expiry.After(now) {
		now = expiry.Add(-time.Nanosecond)
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning: local E2E encryption-key assertion is expired; existing messages remain decryptable.")
	}
	if stableID != "" {
		signingDID = active.Assertion.IdentityDID
	}
	if err := awid.VerifyEncryptionKeyAssertion(active.Assertion, signingDID, stableID, now); err != nil {
		return fmt.Errorf("the home's active encryption key is not this identity's: %w", err)
	}
	return nil
}

// configureE2EEForRead is aw's read-side key setup (cli/go/cmd/aw/mail.go:578-660)
// on the standing keyring, once verifyReadKey has passed. A home with a
// keyring loads a retained key by the wrap's exact key ID, whether or not a
// key is active, as aw installs its archive loader before it looks for the
// active record (mail.go:631-640); the active key, when there is one, opens
// new mail.
func configureE2EEForRead(c *aweb.Client, home standinghome.Home, keyring bool, active *standinghome.EncryptionKey) {
	if !keyring {
		return
	}
	c.Client.SetE2EEArchivedKeyLoader(func(keyID string) (*ecdh.PrivateKey, error) {
		key, err := standinghome.LoadEncryptionKey(home.Root, keyID)
		if err != nil {
			return nil, err
		}
		return key.Private, nil
	})
	if active != nil {
		c.Client.SetE2EEKey(active.Assertion, active.Private)
	}
}
