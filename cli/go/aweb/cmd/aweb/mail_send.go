package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// mailSendFlags are aw's mail send flags (cli/go/cmd/aw/mail.go:1045-1058).
type mailSendFlags struct {
	to, toDID, toAddress, subject, body, bodyFile, priority, conversationID, parent string
	human, humanDomain                                                              string
	e2ee, plaintext                                                                 bool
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
			parent := ""
			if cmd.Flags().Changed("parent") {
				if personRequested(cmd) {
					return usage("--parent is only for an agent's identity, not --human")
				}
				var err error
				if parent, err = validateParentFlag(f.parent); err != nil {
					return err
				}
			}
			parentOnly := strings.TrimSpace(f.conversationID) != "" && parent != "" && !cmd.Flags().Changed("body") && !cmd.Flags().Changed("body-file")
			var text string
			var err error
			if parentOnly {
				text = parentLineBody(parent)
			} else {
				text, err = resolveMailBody(f.body, f.bodyFile)
				if err != nil {
					return err
				}
			}
			targetKind, targetValue, err := resolveMailTarget(f)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("e2ee") && f.plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			recipientLabel := targetValue
			choice := e2eeFlagChoice(cmd, f.e2ee, f.plaintext)
			byStableTeamID := targetKind == "did" && strings.HasPrefix(targetValue, "did:aw:") && cmd.Flags().Changed("to-did")
			if byStableTeamID && choice == awid.E2EERequired {
				return usage("encrypted first contact requires a concrete recipient address; use --to-address")
			}
			ctx := commandContext(cmd)
			// A new plaintext thread reads no keys, as aw's does; a
			// continuation may inherit encryption, and --e2ee requires it.
			use := keysUnused
			switch {
			case choice == awid.E2EERequired:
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
			if err := checkParent(ctx, c, strings.TrimSpace(f.conversationID), parent); err != nil {
				return err
			}
			// The send is a write that comes after reads: the question whether
			// the service takes gzip is asked beside them, not after them.
			c.WarmRequestCompression(ctx)
			c.describeMail(targetValue, f.subject, text)
			req := &awid.SendMessageRequest{
				Subject:        f.subject,
				Body:           text,
				Priority:       awid.MessagePriority(f.priority),
				ConversationID: strings.TrimSpace(f.conversationID),
			}
			if targetKind != "conversation" {
				if err := startNewThread(req); err != nil {
					return err
				}
			}
			encrypt, inherited := choice == awid.E2EERequired, false
			switch targetKind {
			case "conversation":
				// With --plaintext the conversation's encryption changes one
				// notice and nothing about how the mail is sent. So the send's
				// own first read, who the conversation is with, does not wait
				// for that reading: the two are made side by side, and both
				// end before the mail is sent.
				addressed := make(chan error, 1)
				if choice == awid.E2EEPlaintext {
					go func() { addressed <- c.AddressMailConversation(ctx, req) }()
				} else {
					addressed <- nil
				}
				conversation, err := c.MailConversationEncryption(ctx, req.ConversationID)
				addressErr := <-addressed
				if err != nil {
					return fmt.Errorf("reading whether the conversation is end-to-end encrypted: %w", err)
				}
				decision := mailContinuation(cmd, c.Client, conversation, choice)
				encrypt, inherited = decision.Encrypt, decision.Inherited
				if addressErr != nil {
					return addressErr
				}
			default:
				if targetKind, targetValue, err = nameMailRecipient(ctx, c, req, targetKind, targetValue, !encrypt, byStableTeamID); err != nil {
					return err
				}
			}
			if encrypt {
				if err := c.prepareToEncrypt(ctx); err != nil {
					return err
				}
			}
			req.EncryptE2EE, req.E2EEInherited = encrypt, inherited
			sendReq := func(r *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
				if targetKind == "alias" {
					return c.SendMessage(ctx, r)
				}
				return c.SendMessageByIdentity(ctx, r)
			}
			resp, err := sendMailWithParent(sendReq, req, targetKind, targetValue, f.subject, parent, parentOnly, encrypt, inherited)
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, func(any) string {
				if targetKind == "conversation" {
					return fmt.Sprintf("Sent mail in conversation %s (message_id=%s)\n", targetValue, resp.MessageID)
				}
				return fmt.Sprintf("Started a new thread with %s: \"%s\" (conversation_id=%s, message_id=%s)\n", termtext.Line(recipientLabel), termtext.Line(strings.TrimSpace(f.subject)), resp.ConversationID, resp.MessageID)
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
	cmd.Flags().StringVar(&f.conversationID, "conversation-id", "", "Existing mail conversation to continue (no recipient or --subject)")
	cmd.Flags().StringVar(&f.parent, "parent", "", "Parent thread conversation ID (lowercase UUID), or \"none\" to clear (agents only); refused, with nothing sent, when it is this thread or would make a loop that this identity can read")
	cmd.Flags().BoolVar(&f.plaintext, "plaintext", false, "Send explicit server-readable plaintext mail (the default for a new conversation; --conversation-id inherits its conversation's encryption, and is plaintext, with a notice, when that cannot be read or this identity cannot encrypt)")
	cmd.Flags().BoolVar(&f.e2ee, "e2ee", false, "Send E2E encrypted mail; fails closed if encryption keys are missing")
	addPersonFlags(cmd, &f.human, &f.humanDomain, "Send")
	return cmd
}

func sendMailWithParent(
	sendReq func(*awid.SendMessageRequest) (*awid.SendMessageResponse, error),
	req *awid.SendMessageRequest,
	targetKind, targetValue, subject, parent string,
	parentOnly, encrypt, inherited bool,
) (*awid.SendMessageResponse, error) {
	openingWithParent := targetKind != "conversation" && parent != "" && parent != "none" && !parentOnly
	if openingWithParent {
		parentReq := &awid.SendMessageRequest{
			ConversationID:     req.ConversationID,
			NewConversation:    req.NewConversation,
			Subject:            subject,
			Body:               parentLineBody(parent),
			Priority:           awid.PriorityNormal,
			EncryptE2EE:        encrypt,
			E2EEInherited:      inherited,
			ToAlias:            req.ToAlias,
			ToDID:              req.ToDID,
			ToStableID:         req.ToStableID,
			ToAddress:          req.ToAddress,
			ConfirmedRecipient: req.ConfirmedRecipient,
		}
		parentResp, parentErr := sendReq(parentReq)
		if parentErr != nil {
			return nil, networkError(parentErr, targetValue)
		}
		if err := newThreadAnswered(parentReq, parentResp); err != nil {
			return nil, err
		}
		req.ConversationID = parentResp.ConversationID
		req.NewConversation = false
		req.Subject = replySubject("", subject)
		resp, err := sendReq(req)
		if err != nil {
			return nil, fmt.Errorf("thread %s exists with its parent and no message (%w); send the message with --conversation-id %s; do not run the opening command again", parentResp.ConversationID, err, parentResp.ConversationID)
		}
		if strings.TrimSpace(resp.ConversationID) == "" {
			resp.ConversationID = parentResp.ConversationID
		}
		return resp, nil
	}
	resp, err := sendReq(req)
	if err != nil {
		if targetKind == "conversation" {
			return nil, err
		}
		return nil, networkError(err, targetValue)
	}
	if err := newThreadAnswered(req, resp); err != nil {
		return nil, err
	}
	if parent != "" && !parentOnly {
		parentSubject := ""
		if targetKind != "conversation" {
			parentSubject = replySubject("", subject)
		}
		parentReq := &awid.SendMessageRequest{
			ConversationID:     resp.ConversationID,
			Subject:            parentSubject,
			Body:               parentLineBody(parent),
			Priority:           awid.PriorityNormal,
			EncryptE2EE:        encrypt,
			E2EEInherited:      inherited,
			ToAlias:            req.ToAlias,
			ToDID:              req.ToDID,
			ToStableID:         req.ToStableID,
			ToAddress:          req.ToAddress,
			ConfirmedRecipient: req.ConfirmedRecipient,
		}
		if _, parentErr := sendReq(parentReq); parentErr != nil {
			return nil, fmt.Errorf("message sent (conversation_id=%s, message_id=%s), but sending parent line failed: %w", resp.ConversationID, resp.MessageID, parentErr)
		}
	}
	return resp, nil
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
func newThreadAnswered(req *awid.SendMessageRequest, resp *awid.SendMessageResponse) error {
	if req.NewConversation && resp.ConversationID != req.ConversationID {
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
		return confirmedTeamAlias{}, recipientLookupError(target, "agent list", err)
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
		return confirmedTeamAlias{}, recipientLookupError(target, "live roster", err)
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

// clientAgentForAlias is aw's (cli/go/cmd/aw/helpers.go:600-615).
func clientAgentForAlias(ctx context.Context, c *aweb.Client, targetAlias string) (awid.AgentView, bool, error) {
	resp, err := c.Client.ListAgents(ctx)
	if err != nil {
		return awid.AgentView{}, false, err
	}
	targetAlias = strings.TrimSpace(targetAlias)
	for _, agent := range resp.Agents {
		if strings.TrimSpace(agent.Alias) == targetAlias {
			return agent, true, nil
		}
	}
	return awid.AgentView{}, false, nil
}

// recipientLookupError is aw's (cli/go/cmd/aw/helpers.go:596-598).
func recipientLookupError(alias, source string, err error) error {
	return fmt.Errorf("cannot confirm recipient %q: %s lookup failed: %w; retry or use the recipient's full address or DID", alias, source, err)
}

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
	var recipientErr *awid.RecipientResolutionError
	if errors.As(err, &recipientErr) {
		return err
	}
	code, ok := awid.HTTPStatusCode(err)
	if ok && code == http.StatusNotFound {
		switch httpErrorReason(err) {
		case "recipient_identity_not_found":
			if detail := awid.DescribeError(err).Detail; detail != "" && detail != "recipient_identity_not_found" {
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
