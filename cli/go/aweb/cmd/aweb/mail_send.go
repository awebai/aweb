package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// mailSendFlags are aw's mail send flags (cli/go/cmd/aw/mail.go:1045-1058).
type mailSendFlags struct {
	to, toDID, toAddress, subject, body, bodyFile, priority, conversationID string
	human, humanDomain, parent, task, messageID                             string
	e2ee, plaintext, encrypt                                                bool
}

// newMailSendCmd is aw's `mail send` (cli/go/cmd/aw/mail.go:128-330): with a
// recipient it starts a new thread titled by --subject; with
// --conversation-id it continues that conversation. A bare alias is confirmed
// in the selected team, by its agent list or else, for plaintext, by the
// team's live roster at the home's pinned registry.
//
// What differs from aw: every send uses the selected team's client (--team,
// or the home's active team), so aw's search of the home's other teams for an
// alias is not made; the live roster is read signed by this member's key
// alone, since a standing client always holds the selected team's checked
// certificate; aw's identity-only fallback and its local communication logs
// are not in this client; aw's hidden --legacy-plaintext and
// --new-conversation compatibility flags are not carried. An encrypted send
// sets up and publishes the home's key as aw's does (prepareToEncrypt).
func newMailSendCmd() *cobra.Command {
	var f mailSendFlags
	cmd := &cobra.Command{
		Use:   "send",
		Short: "Start a mail thread, or continue one by its conversation ID",
		Long: "Start a mail thread, or continue one by its conversation ID.\n\n" +
			"--task <slug|none> sends the thread's task line beside the mail, after the parent line\n" +
			"of --parent: in a new thread, a parent line opens it and the task line comes before the\n" +
			"mail, and with no parent the mail opens it and the task line follows; in a thread that\n" +
			"exists the lines come before the mail, and with --conversation-id and no body they go\n" +
			"alone. --json names the lines that went in lines_sent.\n\n" + waitingLineHelp + "\n" + handLinesHelp,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errors.New("mail send takes no arguments; name the recipient with --to, --to-did or --to-address")
			}
			recipient := strings.TrimSpace(f.to+f.toDID+f.toAddress) != ""
			if strings.TrimSpace(f.conversationID) != "" {
				if recipient {
					return errors.New("--conversation-id cannot be combined with recipient flags")
				}
				if cmd.Flags().Changed("subject") {
					return errors.New(mailTitleFixedText)
				}
				return nil
			}
			if recipient && strings.TrimSpace(f.subject) == "" {
				return errors.New("A new thread needs a title: add --subject. To continue a conversation instead: aweb mail reply <message_id>")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			messageID, err := chosenMessageID(cmd, f.messageID)
			if err != nil {
				return err
			}
			var parent, task string
			if cmd.Flags().Changed("parent") {
				if personRequested(cmd) {
					return usage("--parent is only for an agent's identity, not --human")
				}
				var err error
				if parent, err = parentFlag(f.parent); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("task") {
				if personRequested(cmd) {
					return usage("--task is only for an agent's identity, not --human")
				}
				var err error
				if task, err = taskFlag(f.task); err != nil {
					return err
				}
			}
			// With no body, a send into a thread that exists is its lines
			// alone, and the last line is the mail (sendMailWithLines).
			bodyless := (parent != "" || task != "") && strings.TrimSpace(f.conversationID) != "" &&
				!cmd.Flags().Changed("body") && !cmd.Flags().Changed("body-file")
			var text string
			if bodyless {
				lines := threadLinesOf(parent, task, "", false)
				text = lines[len(lines)-1].body
			} else {
				var err error
				if text, err = resolveMailBody(f.body, f.bodyFile); err != nil {
					return err
				}
			}
			if err := checkProgramBody(cmd, text); err != nil {
				return err
			}
			targetKind, targetValue, err := resolveMailTarget(f)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("e2ee") && f.plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			if f.encrypt && (cmd.Flags().Changed("e2ee") || f.plaintext) {
				return usage("--encrypt asks for encryption that a person's service may read; it goes with neither --e2ee nor --plaintext")
			}
			recipientLabel := targetValue
			choice := e2eeFlagChoice(cmd, f.e2ee, f.plaintext)
			byStableTeamID := targetKind == "did" && strings.HasPrefix(targetValue, "did:aw:") && cmd.Flags().Changed("to-did")
			if byStableTeamID && (choice == awid.E2EERequired || f.encrypt) {
				return usage("encrypted first contact requires a concrete recipient address; use --to-address")
			}
			ctx := commandContext(cmd)
			// A new plaintext thread reads no keys, as aw's does; a
			// continuation may inherit encryption, and --e2ee requires it.
			use := keysUnused
			switch {
			case choice == awid.E2EERequired, f.encrypt:
				use = keysForSending
			case targetKind == "conversation":
				use = keysForReading
			}
			build := newMessagingClient
			if targetKind == "conversation" {
				build = newContinuationClient
			}
			c, err := build(ctx, cmd, use)
			if err != nil {
				return err
			}
			defer c.Close()
			if parent != "" && c.person != nil {
				return usage("--parent is only for an agent's identity")
			}
			if task != "" && c.person != nil {
				return usage("--task is only for an agent's identity")
			}
			into := strings.TrimSpace(f.conversationID)
			if targetKind != "conversation" {
				into = unknownConversation
			}
			if !bodyless {
				if err := checkHandLine(ctx, c, text, into); err != nil {
					return err
				}
			}
			if err := checkLineCloses(ctx, c, text, into); err != nil {
				return err
			}
			if err := checkMailStateLine(ctx, c, text, into); err != nil {
				return err
			}
			// This command writes after its reads: whether the service takes gzip is
			// asked beside them, not after them.
			c.WarmRequestCompression(ctx)
			c.describeMail(targetValue, f.subject, text)
			req := &awid.SendMessageRequest{
				Subject:        f.subject,
				Body:           text,
				Priority:       awid.MessagePriority(f.priority),
				ConversationID: strings.TrimSpace(f.conversationID),
			}
			chooseMessageID(req, messageID)
			if targetKind != "conversation" {
				if err := startNewThread(req); err != nil {
					return err
				}
			}
			if parent != "" {
				if err := checkThreadParent(ctx, c, req.ConversationID, parent); err != nil {
					return err
				}
			}
			// --encrypt is asked of this mail, whatever its thread holds.
			encrypt, inherited := choice == awid.E2EERequired || f.encrypt, false
			if targetKind == "conversation" {
				if err := checkProgramThread(ctx, c, into); err != nil {
					return err
				}
				if err := checkVerbLineIn(ctx, c, text, into); err != nil {
					return err
				}
			}
			switch {
			case targetKind == "conversation" && f.encrypt:
			case targetKind == "conversation":
				if encrypt, inherited, err = continueMailConversation(ctx, cmd, c, req, choice); err != nil {
					return err
				}
			default:
				if targetKind == "address" && programSeatAt(c.Home.Root) != nil {
					if targetValue, err = programAddressAlias(c, targetValue); err != nil {
						return err
					}
					targetKind = "alias"
				}
				if targetKind, targetValue, err = nameMailRecipient(ctx, c, req, targetKind, targetValue, !encrypt, byStableTeamID); err != nil {
					return err
				}
				if err := checkProgramRecipient(ctx, c, req, recipientLabel); err != nil {
					return err
				}
				if err := checkVerbLine(ctx, c, text, into, func() (bool, error) { return newThreadIsWithPerson(ctx, c, req) }); err != nil {
					return err
				}
				// A new thread with the person has its parent from its
				// first mail, when the agent's record says so
				// (docs/mail-and-chat.md, "A new thread with the person").
				if err := checkNewThreadParent(ctx, c, parent, func() (bool, error) {
					return newThreadIsWithPerson(ctx, c, req)
				}); err != nil {
					return err
				}
			}
			if encrypt {
				if err := c.prepareToContinue(ctx, inherited); err != nil {
					return err
				}
			}
			req.EncryptE2EE, req.E2EEInherited, req.E2EEAsked = encrypt, inherited, f.encrypt
			resp, linesSent, err := sendMailWithLines(c, func(req *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
				if targetKind == "alias" {
					return c.SendMessage(ctx, req)
				}
				return c.SendMessageByIdentity(ctx, req)
			}, req, parent, task, bodyless, sendAgain{mailbox: mailSelectionOf(cmd).flags(), plaintext: choice == awid.E2EEPlaintext})
			if err != nil {
				if targetKind == "conversation" || isChosenSendOutcome(err) {
					return chosenSendError(err)
				}
				return networkError(err, targetValue)
			}
			if err := newThreadAnswered(req, resp); err != nil {
				return err
			}
			warnBodyNotCompared(cmd, resp)
			return printOutput(cmd, mailSendAnswer{SendMessageResponse: resp, LinesSent: linesSent}, func(any) string {
				if line := sentBeforeLine(resp); line != "" {
					return line
				}
				if targetKind == "conversation" {
					return fmt.Sprintf("Sent mail in conversation %s (message_id=%s)\n", targetValue, resp.MessageID)
				}
				return newThreadText(recipientLabel, f.subject, resp.ConversationID, resp.MessageID, mailSelectionOf(cmd))
			})
		},
	}
	cmd.Flags().StringVar(&f.to, "to", "", "Recipient name within the active team, or a routable address")
	cmd.Flags().StringVar(&f.toDID, "to-did", "", "Recipient key DID, or a verified teammate's stable DID for a new plaintext thread")
	cmd.Flags().StringVar(&f.toAddress, "to-address", "", "Recipient address (domain/name)")
	cmd.Flags().StringVar(&f.subject, "subject", "", "Title of the new thread (required with a recipient)")
	cmd.Flags().StringVar(&f.body, "body", "", "Body (inline; prefer --body-file)")
	cmd.Flags().StringVar(&f.bodyFile, "body-file", "", "Read the message body from this file")
	cmd.Flags().StringVar(&f.priority, "priority", "normal", "Priority: low|normal|high|urgent")
	cmd.Flags().StringVar(&f.parent, "parent", "", "Parent conversation ID, or none to clear")
	cmd.Flags().StringVar(&f.task, "task", "", "The thread's Task: its slug, or none (sends the thread's task line)")
	cmd.Flags().StringVar(&f.conversationID, "conversation-id", "", "Existing mail conversation to continue (no recipient or --subject)")
	cmd.Flags().BoolVar(&f.plaintext, "plaintext", false, "Send explicit server-readable plaintext mail (the default for a new conversation; --conversation-id inherits its conversation's encryption, is plaintext, with a notice, when that cannot be read, and is refused when the conversation is encrypted and this identity cannot encrypt)")
	cmd.Flags().BoolVar(&f.e2ee, "e2ee", false, "Send E2E encrypted mail; fails closed if encryption keys are missing")
	cmd.Flags().BoolVar(&f.encrypt, "encrypt", false, "Send encrypted mail, also to a person whose key a service holds (that service can read it, and is named first); nothing is sent when the recipient has no key, or has a held key and is not a person")
	addMessageIDFlag(cmd, &f.messageID)
	addPersonFlags(cmd, &f.human, &f.humanDomain, "Send")
	return cmd
}

// newThreadText is newThreadSent, but for an agent (AWEB_STANDING_CLIENT is set
// in its shell), in this fork: its answer comes to it as mail in its session,
// and `mail inbox` would mark that mail read before it comes. So an agent is
// told only that the thread is started.
func newThreadText(recipient, subject, conversationID, messageID string, selection mailSelection) string {
	if os.Getenv("AWEB_STANDING_CLIENT") == "" {
		return newThreadSent(recipient, subject, conversationID, messageID, selection)
	}
	return fmt.Sprintf("Started a new thread with %s: \"%s\" (conversation_id=%s, message_id=%s)\n",
		termtext.Line(recipient), termtext.Line(strings.TrimSpace(subject)), conversationID, messageID)
}

// newThreadSent is what a new thread's send says (the first-run analysis,
// J35): to whom it went, where the answer comes and how to read it, and the
// ids on a trailing Detail line; --json has them as fields. The inbox
// command repeats the mailbox selection the send was made with, as the
// answer comes to that mailbox (aweb-expert-reviewer's second return of
// PR 565, item 2).
func newThreadSent(recipient, subject, conversationID, messageID string, selection mailSelection) string {
	return fmt.Sprintf("Sent to %s: \"%s\". The answer comes by mail; read it with:\n\n  aweb mail inbox%s\n\nDetail: conversation_id=%s, message_id=%s\n",
		termtext.Line(recipient), termtext.Line(strings.TrimSpace(subject)), selection.flags(), conversationID, messageID)
}

// mailSendAnswer is `mail send --json`'s answer: the service's answer to the
// mail, and the lines that the command sent beside it (lines_sent: "parent",
// "task", in the order sent; absent when none went).
type mailSendAnswer struct {
	*awid.SendMessageResponse
	LinesSent []string `json:"lines_sent,omitempty"`
}

// continueMailConversation is how a mail that continues req's conversation
// is sent: whether it is encrypted, and whether that was inherited from the
// conversation, as choice asks. `mail send --conversation-id`, `mail reply`
// and `mail state` send by it.
func continueMailConversation(ctx context.Context, cmd *cobra.Command, c messaging, req *awid.SendMessageRequest, choice awid.E2EEChoice) (encrypt, inherited bool, err error) {
	// With --plaintext, or for a sender that cannot encrypt, the
	// conversation's encryption says whether the mail goes, or changes one
	// notice, and nothing about how the mail is sent. So the send's own first
	// read, who the conversation is with, does not wait for that reading: the
	// two are made side by side, and both end before the mail is sent. A read of
	// the recipient that fails is the send's to make again, whose error says
	// what was not sent.
	var recipient sync.WaitGroup
	if choice == awid.E2EEPlaintext || choice == awid.E2EEInherit && c.cannotEncrypt() != "" {
		recipient.Go(func() { _ = c.AddressMailConversation(ctx, req) })
	}
	conversation, err := c.MailConversationEncryption(ctx, req.ConversationID)
	recipient.Wait()
	if err != nil {
		return false, false, fmt.Errorf("reading whether the conversation is end-to-end encrypted: %w; nothing was sent", err)
	}
	decision, err := mailContinuation(cmd, c, conversation, choice)
	if err != nil {
		return false, false, err
	}
	return decision.Encrypt, decision.Inherited, nil
}

// nameMailRecipient gives req, a new thread's mail, the recipient that kind and
// value name: a DID, an address, or a bare alias, which is first confirmed in
// the selected team (confirmTeamAlias). It returns the kind and the value that
// the mail is sent by: another identity than the alias when only the team's
// live roster names the member. With byStableTeamID the DID is a teammate's
// stable ID (did:aw), and its current key is the one that the team's roster
// and the identity's own authority both establish (mailTeamRecipientKey).
func nameMailRecipient(ctx context.Context, c messaging, req *awid.SendMessageRequest, kind, value string, useLiveRoster, byStableTeamID bool) (string, string, error) {
	switch kind {
	case "alias":
		confirmed, err := confirmTeamAlias(ctx, c, value, useLiveRoster)
		if err != nil {
			return kind, value, err
		}
		req.ToAlias = value
		switch confirmed.source {
		case teamAliasFromAgentList:
			// The agent list confirms the member: the signature binds
			// it, and the server routes by the alias.
			req.ConfirmedRecipient = confirmed.recipient
		case teamAliasFromLiveRoster:
			liveKind, liveValue := confirmed.live.identityTarget()
			req.ToAlias = ""
			applyMailRecipientTarget(req, liveKind, liveValue)
			// The live team roster already binds the member's current
			// key; keep it with the stable ID.
			req.ToDID = strings.TrimSpace(confirmed.live.DIDKey)
			kind, value = liveKind, liveValue
		}
	case "did":
		if byStableTeamID {
			key, err := mailTeamRecipientKey(ctx, c, value, teamServiceResolver)
			if err != nil {
				return kind, value, err
			}
			req.ToStableID, req.ToDID = value, key
		} else {
			req.ToDID = value
		}
	case "address":
		req.ToAddress = value
	}
	return kind, value, nil
}

// resolveMailTarget is aw's (cli/go/cmd/aw/mail.go:518-556): exactly one of
// the recipient flags, or a conversation, with --to read as a DID, an address
// or an alias by its form.
func resolveMailTarget(f mailSendFlags) (string, string, error) {
	count := 0
	for _, v := range []string{f.to, f.toDID, f.toAddress} {
		if strings.TrimSpace(v) != "" {
			count++
		}
	}
	if conversationID := strings.TrimSpace(f.conversationID); conversationID != "" {
		if count > 0 {
			return "", "", errors.New("--conversation-id cannot be combined with recipient flags")
		}
		return "conversation", conversationID, nil
	}
	if count == 0 {
		return "", "", errors.New("missing required recipient flag: one of --to, --to-did, or --to-address")
	}
	if count > 1 {
		return "", "", errors.New("recipient flags are mutually exclusive: use only one of --to, --to-did, or --to-address")
	}
	if err := refuseSenderLabel(f.to + f.toAddress); err != nil {
		return "", "", err
	}
	if value := awid.NormalizeHostedHandleAddress(f.to); value != "" {
		switch {
		case strings.HasPrefix(value, "did:"):
			return "did", value, nil
		case strings.Contains(value, "/"):
			return "address", value, nil
		default:
			return "alias", value, nil
		}
	}
	if value := strings.TrimSpace(f.toDID); value != "" {
		return "did", value, nil
	}
	return "address", awid.NormalizeHostedHandleAddress(f.toAddress), nil
}

// applyMailRecipientTarget is aw's (cli/go/cmd/aw/mail.go:57-71).
func applyMailRecipientTarget(req *awid.SendMessageRequest, kind, value string) {
	value = strings.TrimSpace(value)
	switch {
	case value == "":
		return
	case kind == "did" && strings.HasPrefix(value, "did:aw:"):
		req.ToStableID = value
	case kind == "did":
		req.ToDID = value
	case kind == "address":
		req.ToAddress = value
	default:
		req.ToAlias = value
	}
}

// startNewThread is aw's (cli/go/cmd/aw/mail.go:107-116): a fresh
// client-signed conversation ID the server must not merge into another.
func startNewThread(req *awid.SendMessageRequest) error {
	id, err := awid.GenerateUUID4()
	if err != nil {
		return err
	}
	req.NewConversation, req.ConversationID = true, id
	return nil
}

// newThreadAnswered is aw's (cli/go/cmd/aw/mail.go:118-126): a server that
// answered a new thread with another conversation is refused without retry.
//
// A mail sent before under a chosen message ID is in the thread that its
// first send opened: a retry does not know it, and the read by ID names it.
func newThreadAnswered(req *awid.SendMessageRequest, resp *awid.SendMessageResponse) error {
	if req.NewConversation && resp.ConversationID != req.ConversationID && !sentBefore(resp) {
		return fmt.Errorf("server does not support new conversations: returned a different conversation_id; the message may already have been sent; do not retry automatically")
	}
	return nil
}

type teamAliasSource int

const (
	teamAliasUnconfirmed teamAliasSource = iota
	teamAliasFromAgentList
	teamAliasFromLiveRoster
)

// confirmedTeamAlias is aw's (cli/go/cmd/aw/chat.go:118-133): a bare alias
// confirmed in the selected team.
type confirmedTeamAlias struct {
	source     teamAliasSource
	sessionDID string
	recipient  *awid.ConfirmedRecipient
	live       liveTeamMemberAliasTarget
}

// confirmTeamAlias is aw's (cli/go/cmd/aw/chat.go:135-172): the identity the
// team's agent list names for the alias, or else, with useLiveRoster, the
// member the team's live roster names. A failed lookup refuses; an alias
// neither confirms is unconfirmed.
func confirmTeamAlias(ctx context.Context, c messaging, target string, useLiveRoster bool) (confirmedTeamAlias, error) {
	target = strings.TrimSpace(target)
	if !shouldTryLiveRosterAliasFallback(target) {
		return confirmedTeamAlias{}, nil
	}
	agent, found, err := clientAgentForAlias(ctx, c.Client, target)
	if err != nil {
		return confirmedTeamAlias{}, recipientLookupError(c, target, "agent list", err)
	}
	if found {
		recipient, err := agentListRecipient(target, agent)
		if err != nil {
			return confirmedTeamAlias{}, err
		}
		sessionDID := firstNonEmpty(recipient.StableID, recipient.DID)
		return confirmedTeamAlias{source: teamAliasFromAgentList, sessionDID: sessionDID, recipient: recipient}, nil
	}
	if !useLiveRoster {
		return confirmedTeamAlias{}, nil
	}
	live, liveFound, err := resolveLiveTeamMemberAliasTarget(ctx, c, target)
	if err != nil {
		return confirmedTeamAlias{}, recipientLookupError(c, target, "live roster", err)
	}
	if liveFound {
		if _, value := live.identityTarget(); strings.TrimSpace(value) != "" {
			return confirmedTeamAlias{source: teamAliasFromLiveRoster, sessionDID: strings.TrimSpace(value), live: live}, nil
		}
	}
	return confirmedTeamAlias{}, nil
}

// agentListRecipient is aw's (cli/go/cmd/aw/chat.go:174-184).
func agentListRecipient(alias string, agent awid.AgentView) (*awid.ConfirmedRecipient, error) {
	recipient := &awid.ConfirmedRecipient{DID: strings.TrimSpace(agent.DIDKey), StableID: strings.TrimSpace(agent.DIDAW)}
	if recipient.DID == "" && recipient.StableID == "" {
		return nil, fmt.Errorf("cannot confirm recipient %q: the agent list names no DID for it; use the recipient's full address or DID", alias)
	}
	return recipient, nil
}

// clientAgentForAlias is aw's (cli/go/cmd/aw/helpers.go:600-615), read by
// key instead of from the whole roster (aweb-aegq.4.9).
func clientAgentForAlias(ctx context.Context, c *aweb.Client, targetAlias string) (awid.AgentView, bool, error) {
	return c.Client.TeamMemberByAlias(ctx, targetAlias)
}

// recipientLookupError is aw's (cli/go/cmd/aw/helpers.go:596-598), except
// when the sender's own membership was removed: then no retry and no other
// spelling of the recipient can help (aweb-aejm).
func recipientLookupError(c messaging, alias, source string, err error) error {
	if ownCertificateRevoked(err) {
		return removedSenderError{team: c.Service.Team, person: c.person != nil, err: err}
	}
	// Nobody can say it now, so no other spelling helps either.
	var unread *awid.UnansweredReadError
	if errors.As(err, &unread) {
		return awid.NotSent(fmt.Sprintf("Whether %s is in your team could not be checked now.", termtext.Line(alias)), err)
	}
	return fmt.Errorf("cannot confirm recipient %q: %s lookup failed: %w; retry or use the recipient's full address or DID", alias, source, err)
}

// ownCertificateRevoked reports whether err is the team's registry refusing
// the sender's own member standing because the team revoked the sender's
// certificate: the sender was removed from the team.
func ownCertificateRevoked(err error) bool {
	var standing *awid.MemberStandingError
	var registry *awid.RegistryError
	return errors.As(err, &standing) && errors.As(standing.Err, &registry) &&
		registry.StatusCode == http.StatusConflict && strings.TrimSpace(registry.Detail) == "Certificate has been revoked"
}

// removedSenderError says that the sender is no longer a member of the
// team, and what can be done, in place of the registry's answer, which it
// keeps as its cause.
type removedSenderError struct {
	team   string
	person bool
	err    error
}

func (e removedSenderError) Error() string {
	team := "the team"
	if strings.TrimSpace(e.team) != "" {
		team = "the team " + e.team
	}
	if e.person {
		return "You were removed from " + team + ", so nothing can be sent as its member. To take part in it again, ask one of its admins to invite you back."
	}
	return "This agent was removed from " + team + ", so nothing can be sent as its member. To take part in it again, one of the team's admins must add it back."
}

func (e removedSenderError) Unwrap() error { return e.err }

// liveTeamMemberAliasTarget is aw's (cli/go/cmd/aw/helpers.go:622-640).
type liveTeamMemberAliasTarget struct {
	Alias   string
	Address string
	DIDAW   string
	DIDKey  string
}

func (t liveTeamMemberAliasTarget) identityTarget() (kind, value string) {
	if strings.TrimSpace(t.DIDAW) != "" {
		return "did", strings.TrimSpace(t.DIDAW)
	}
	if strings.TrimSpace(t.DIDKey) != "" {
		return "did", strings.TrimSpace(t.DIDKey)
	}
	if strings.TrimSpace(t.Address) != "" {
		return "address", strings.TrimSpace(t.Address)
	}
	return "", ""
}

// shouldTryLiveRosterAliasFallback is aw's (cli/go/cmd/aw/helpers.go:642-645).
func shouldTryLiveRosterAliasFallback(targetAlias string) bool {
	targetAlias = strings.TrimSpace(targetAlias)
	return targetAlias != "" && !strings.Contains(targetAlias, "/") && !strings.Contains(targetAlias, "~") && !strings.HasPrefix(targetAlias, "did:")
}

// resolveLiveTeamMemberAliasTarget is aw's (cli/go/cmd/aw/helpers.go:647-693)
// on the checked binding: the selected team's member at the home's pinned
// registry, read signed by this member's key. A member the roster lacks is
// not found.
func resolveLiveTeamMemberAliasTarget(ctx context.Context, c messaging, targetAlias string) (liveTeamMemberAliasTarget, bool, error) {
	targetAlias = strings.TrimSpace(targetAlias)
	domain, team, err := awid.ParseTeamID(c.Service.Team)
	if err != nil {
		return liveTeamMemberAliasTarget{}, false, err
	}
	registry := awid.NewAWIDRegistryClient(nil, nil)
	if err := registry.Resolver.TrustRegistryOrigin(c.Service.Registry); err != nil {
		return liveTeamMemberAliasTarget{}, false, err
	}
	var member *awid.TeamMemberReference
	if sign := c.InteractiveSigner(); c.SigningKey() == nil && sign != nil {
		// A self-held person's key signs through their session.
		member, err = registry.ResolveTeamMemberWithSigner(ctx, c.Service.Registry, domain, team, targetAlias, c.DID(), sign)
	} else {
		member, err = registry.ResolveTeamMember(ctx, c.Service.Registry, domain, team, targetAlias, c.SigningKey())
	}
	if err != nil {
		var registryErr *awid.RegistryError
		if errors.As(err, &registryErr) && registryErr.StatusCode == http.StatusNotFound {
			return liveTeamMemberAliasTarget{}, false, nil
		}
		return liveTeamMemberAliasTarget{}, false, err
	}
	return liveTeamMemberAliasTarget{
		Alias:   strings.TrimSpace(member.Alias),
		Address: strings.TrimSpace(member.MemberAddress),
		DIDAW:   strings.TrimSpace(member.MemberDIDAW),
		DIDKey:  strings.TrimSpace(member.MemberDIDKey),
	}, true, nil
}

// networkError is aw's (cli/go/cmd/aw/helpers.go:1647-1673): a
// recipient the service cannot resolve is named with the recovery. Any other
// 404 names the recipient in --json's message too, beside the service's
// status and sentence: the service's mail refusal does not name it.
func networkError(err error, target string) error {
	if refused := humanMailOnlyRefusal(err); refused != err {
		return refused
	}
	if settled := chosenSendError(err); settled != err {
		return settled
	}
	var recipientErr *awid.RecipientResolutionError
	if errors.As(err, &recipientErr) {
		// An address whose registry is the frozen one is refused by name
		// (aweb-cli.md §3).
		var frozen *registrysel.FrozenRegistryError
		if errors.As(err, &frozen) {
			return refuse("registry_frozen", "%s cannot be sent to: %v, which the clean client never uses.", target, frozen)
		}
		return err
	}
	code, ok := awid.HTTPStatusCode(err)
	// The service refuses mail to its own sender, saying why and what to do
	// (aweb-aegn.16); that sentence is the whole answer.
	if ok && code == http.StatusBadRequest && httpErrorReason(err) == "self_send" {
		if detail := awid.DescribeError(err).Detail; detail != "" && detail != "self_send" {
			return &plainRefusal{text: termtext.Line(detail), err: err}
		}
	}
	if ok && code == http.StatusNotFound {
		switch httpErrorReason(err) {
		case "recipient_identity_not_found":
			if detail := awid.DescribeError(err).Detail; detail != "" && detail != "recipient_identity_not_found" {
				// The sentence about a name in the team does not say which name.
				if !strings.Contains(target, "/") && !strings.Contains(detail, target) {
					detail = fmt.Sprintf("agent not found: %s. %s", target, detail)
				}
				return &plainRefusal{text: termtext.Line(detail), err: err}
			}
			return fmt.Errorf("%s is not a member of your team or a registered address. Check the name with `aweb workspace status`.", target)
		case "local_recipient_route_missing":
			return errors.New(awid.UnreachableAddressText(target))
		}
		return &plainRefusal{text: fmt.Sprintf("agent not found: %s", target), err: err}
	}
	return err
}

// httpErrorReason is aw's (cli/go/cmd/aw/helpers.go).
func httpErrorReason(err error) string {
	body, ok := awid.HTTPErrorBody(err)
	if !ok {
		return ""
	}
	var envelope struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &envelope) != nil {
		return ""
	}
	return strings.TrimSpace(envelope.Reason)
}
