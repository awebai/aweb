package main

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
// windowed by --limit from its oldest message or --newest from its end. It
// reads with the team client and decrypts with the home's own keys. With
// --envelope, the one exact message is exported for `aweb verify` as aw
// exports it: its original signed bytes and adjacent ID presentation.
func newMailShowCmd() *cobra.Command {
	var messageID, conversationID, human, humanDomain string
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
				return printOutput(cmd, resp, func(v any) string { return formatMailShowResponse(v.(*awid.InboxResponse), "", mailSelectionOf(cmd)) })
			}
			resp, state, notice, err := showConversation(ctx, c, conversationID, limit, newest)
			if err != nil {
				return err
			}
			if loop, _ := walkThreadParents(ctx, c, conversationID, state.ParentConversationID, nil); loop {
				state.dropLoopParent()
			}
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
			return printOutput(cmd, mailThreadAnswer{resp, state}, func(any) string {
				visible := *resp
				visible.Messages = filterVisibleMessages(resp.Messages, isLine)
<<<<<<< HEAD
				return formatMailShowResponse(&visible, notice) + formatThreadState(state)
=======
				return formatMailShowResponse(&visible, notice, mailSelectionOf(cmd)) + formatThreadState(state)
>>>>>>> origin/one-organisation
			})
		},
	}
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "Mail conversation to inspect")
	cmd.Flags().StringVar(&messageID, "message-id", "", "Exact message to show")
	cmd.Flags().BoolVar(&envelope, "envelope", false, "With --message-id, export the message's original signed envelope and ID presentation for aweb verify")
	cmd.Flags().IntVar(&limit, "limit", 200, "For --conversation-id, max messages from the OLDEST end; exact --message-id reads are not windowed")
	cmd.Flags().IntVar(&newest, "newest", 0, "For --conversation-id, show the newest N messages of the whole conversation, oldest first; has_more says whether older messages exist. Not with --limit")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

// showConversation returns the requested window and the state of the whole thread.
func showConversation(ctx context.Context, c messaging, conversationID string, limit, newest int) (*awid.InboxResponse, threadState, string, error) {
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
		start := max(0, len(messages)-newest)
		resp := &awid.InboxResponse{Messages: messages[start:], HasMore: start > 0}
		return resp, state, mailNewestNotice(len(resp.Messages), len(messages)), nil
	}
	resp, err := c.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: limit, KeepUndecryptable: true})
	if err != nil {
		return nil, state, "", mailShowConversationError(err, conversationID)
	}
	if len(resp.Messages) > 0 {
		// The window may leave out what closed a question.
		if _, read, err := readThread(ctx, c, conversationID, nil); err != nil {
			state.Unknown = err.Error()
		} else {
			state = read
		}
	}
	return resp, state, mailWindowNotice(len(resp.Messages), limit), nil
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

// mailWindowNotice is aw's (cli/go/cmd/aw/format.go:282-300): a conversation
// read that filled its limit may have newer messages it does not show. aw has
// no way to the newer ones; aweb has --newest, so its notice names it.
func mailWindowNotice(returned, limit int) string {
	if limit <= 0 || returned < limit {
		return ""
	}
	if limit < 500 {
		return fmt.Sprintf(
			"  NOTE: this is the OLDEST %d, which is all --limit allowed. There may be more, and any newer\n"+
				"  messages are not shown. Re-run with a higher --limit (up to 500) to find out, or with\n"+
				"  --newest N for the newest N of the whole conversation.",
			limit,
		)
	}
	return fmt.Sprintf(
		"  NOTE: this is the OLDEST %d, which is all --limit allowed. There may be more, and any newer\n"+
			"  messages are not shown. Completeness cannot be established at the server's 500-message\n"+
			"  ceiling; re-run with --newest N for the newest N of the whole conversation.",
		limit,
	)
}

// mailNewestNotice reports how much older mail the newest window omits.
func mailNewestNotice(shown, total int) string {
	if shown >= total {
		return ""
	}
	return fmt.Sprintf(
		"  NOTE: these are the NEWEST %d of %d messages; the %d older ones are not shown.\n"+
			"  Re-run with a higher --newest to see more.",
		shown, total, total-shown,
	)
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
	return buildMessagingClient(ctx, cmd, use, newTeamClient)
}

// newContinuationClient is newMessagingClient for a command that continues
// an existing conversation, which a rotated global identity may continue
// signed by its current key alone (continuationTeamClient).
func newContinuationClient(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	return buildMessagingClient(ctx, cmd, use, continuationTeamClient)
}

func buildMessagingClient(ctx context.Context, cmd *cobra.Command, use keyUse, build func(context.Context, standinghome.Home, string, ...localCheck) (*aweb.Client, standinghome.Service, error)) (messaging, error) {
	if p, err := actingPerson(cmd); err != nil {
		return messaging{}, err
	} else if p != nil {
		return newPersonMessaging(ctx, cmd, p, use)
	}
	home, err := selectedMessagingHome(cmd)
	if err != nil {
		return messaging{}, err
	}
	if home.State == standinghome.StateGrantSeat {
		// A seat holds no keyring: it would encrypt and decrypt through its
		// resident's custody, never with keys of its own.
		c, service, err := grantSeatClient(ctx, home, selectedTeam(cmd))
		if err != nil {
			return messaging{}, err
		}
		return messaging{Client: c, Service: service, Home: home, keysRead: true, parentStatus: &parentStatus{}}, nil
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
<<<<<<< HEAD
	m := messaging{Client: c, Keys: keys, keysRead: use != keysUnused, Service: service, Home: home, personCache: &personIDCache{}, parentStatus: &parentStatus{}}
=======
	m := messaging{Client: c, Keys: keys, Service: service, Home: home, personCache: &personIDCache{}, parentStatus: &parentStatus{}}
>>>>>>> origin/one-organisation
	m.maybeRenewEncryptionKey(ctx, cmd.ErrOrStderr())
	return m, nil
}

// messaging is a team client with the home's keys set, the keys, nil when the
// home has none or the command reads none, and the checked service binding
// the client was built for. For a person (newPersonMessaging) there is no
// home and no keys, person is the command's signing session and standing the
// client's member standing source, which signs through that session.
type messaging struct {
	*aweb.Client
<<<<<<< HEAD
	Keys *standinghome.EncryptionKey
	// keysRead says that the client holds what the seat encrypts with, or
	// that the seat has nothing: the command read the home's keys, or the seat
	// is a grant's, which encrypts through its resident's custody.
	keysRead    bool
=======
	Keys        *standinghome.EncryptionKey
>>>>>>> origin/one-organisation
	Service     standinghome.Service
	Home        standinghome.Home
	person      *humanSigningSession
	standing    *teamStandingSource
	personCache *personIDCache
	// parentStatus is the status evidence of this command's parent checks.
	parentStatus *parentStatus
}

// Close ends a person's signing session, wiping their unlocked key; a
// standing home's client holds nothing to close.
func (m messaging) Close() {
	if m.person != nil {
		m.person.close()
	}
}

// cannotEncrypt says that this seat can encrypt no mail, so that whatever it
// sends without --e2ee is plaintext. It is the client's own answer
// (awid.Client.E2EESendUnavailable), which it gives from the keys and the
// custody that it holds, with no request, and by which the continuation rule
// (awid.ContinuationEncryption) decides too. It is false where the client
// cannot speak for the seat, because the command read no keys (keysUnused),
// and for a person, who is no seat.
func (m messaging) cannotEncrypt() bool {
	return m.keysRead && m.Client.Client.E2EESendUnavailable() != ""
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
// before any network use. It is checked as of just before its expiry, so an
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
