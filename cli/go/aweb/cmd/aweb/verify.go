package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

// verify is aw's (cli/go/cmd/aw/verify.go and who_received.go at the frozen
// source): a recipient verifies an exported message, its original signed
// bytes and the sender's adjacent ID presentation, using only DNS and public
// registry reads, and answers the same responsibility result as who: which
// human, if any, is responsible for the sender. No identity, team, token or
// home is read. A verified signature alone does not establish a responsible
// human. The export's reserved evidence member is accepted and never
// interpreted, as aw keeps it neutral.

// messageExport carries original signed bytes and the adjacent ID
// presentation. No server projection or previous verification result is an
// input to verification.
type messageExport struct {
	V                 int                       `json:"v"`
	Type              string                    `json:"type"`
	SignedPayload     string                    `json:"signed_payload,omitempty"`
	Signature         string                    `json:"signature,omitempty"`
	SigningKeyID      string                    `json:"signing_key_id,omitempty"`
	EncryptedEnvelope *awid.E2EEMessageEnvelope `json:"encrypted_envelope,omitempty"`
	IDChain           awid.ReceivedIDChain      `json:"id_chain,omitempty"`
	// Evidence is reserved and versioned; it is kept, never trusted or
	// interpreted.
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

// verifyOptions are a recipient's verification inputs: an explicit registry
// origin, used under who's own restriction, and the DNS resolver.
type verifyOptions struct {
	RegistryURL string
	TXTResolver awid.TXTResolver
}

func newVerifyCmd() *cobra.Command {
	var registry string
	cmd := &cobra.Command{
		Use:   "verify [FILE|-]",
		Short: "Check who really sent a message",
		Long: "Verify an exported signed message using only its original signed content,\n" +
			"DNS and public registry reads. No identity, team, token or home is needed.\n" +
			"FILE defaults to stdin; - also reads stdin. Export with:\n" +
			"  aweb mail show --message-id ID --envelope > message.json\n\n" +
			"It answers the same responsibility result as who, with invalid proof shown\n" +
			"explicitly as invalid: outcome unknown and identity_valid false. Lookup\n" +
			"failures are unavailable, never valid. A verified signature alone does not\n" +
			"establish a responsible human. Encrypted exports are verified without\n" +
			"decrypting their content. Exit 0 for valid or ordinary unknown results, 1 for\n" +
			"invalid proof, 2 for unavailable evidence or unreadable input.\n\n" +
			"It checks message authentication and ID-tree responsibility only: not team\n" +
			"membership, creation or approval evidence, hardware grade or human action. An\n" +
			"export's reserved evidence is accepted and never evaluated.\n\n" +
			"Each domain's registry is the one its _awid record names. --registry supplies\n" +
			"one where the record names none or the frozen registry, and cannot\n" +
			"contradict a named one; without it such a domain's evidence is unavailable.\n" +
			"It does not use your local identity or change your registry settings.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			input := cmd.InOrStdin()
			if len(args) == 1 && args[0] != "-" {
				file, err := os.Open(args[0])
				if err != nil {
					return refuse("error", "read envelope: %v", err)
				}
				defer file.Close()
				input = file
			}
			raw, err := awid.ReadAllBounded(input, awid.MaxResponseSize)
			if err != nil {
				return refuse("error", "read envelope: %v", err)
			}
			out := verifyExportedMessage(cmd.Context(), raw, verifyOptions{RegistryURL: registry, TXTResolver: teamServiceResolver})
			if err := printOutput(cmd, out, formatVerifiedMessage); err != nil {
				return err
			}
			// The one result is printed; a nonzero ending is diagnosed on
			// stderr.
			result := (*retainedResult)(nil)
			if out.IdentityValid != nil && !*out.IdentityValid {
				result = &retainedResult{exit: 1, message: "invalid message proof: " + out.Reason}
			} else if out.Outcome == "unavailable" {
				result = &retainedResult{exit: 2, message: "message proof unavailable: " + out.Reason}
			}
			if result == nil {
				return nil
			}
			fmt.Fprintln(cmd.ErrOrStderr(), result.message)
			return result
		},
	}
	cmd.Flags().StringVar(&registry, "registry", "", "Registry origin, for a domain whose _awid record names none or the frozen one; it cannot contradict a named one")
	return cmd
}

func messageVerificationFailure(id, reason string, invalid bool) whoAnswer {
	result := awid.IDChainResult{Outcome: "unavailable", Reason: reason}
	if invalid {
		no := false
		result.Outcome = "unknown"
		result.IdentityValid = &no
	}
	return whoAnswer{ID: id, IDChainResult: result}
}

// verifyExportedMessage is aw's: the export is closed and strict, its
// signature is checked on the original bytes, the sender comes only from
// those bytes, a structurally invalid presentation is refused before any
// lookup, and the chain verdict reads current status at each domain's
// registry, chosen by its _awid record.
func verifyExportedMessage(ctx context.Context, raw []byte, opts verifyOptions) whoAnswer {
	var export messageExport
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&export); err != nil {
		return messageVerificationFailure("", "malformed_envelope", true)
	}
	if decoder.Decode(new(any)) != io.EOF || export.V != 1 || export.Type != "aweb.message-envelope" || !uniqueExportMembers(raw) {
		return messageVerificationFailure("", "malformed_envelope", true)
	}
	message := awid.InboxMessage{IDChain: export.IDChain}
	address := ""
	if encrypted := export.EncryptedEnvelope; encrypted != nil {
		if export.SignedPayload != "" || export.Signature != "" || export.SigningKeyID != "" {
			return messageVerificationFailure("", "malformed_envelope", true)
		}
		if awid.VerifyE2EEMessageEnvelopeSignature(encrypted) != nil {
			return messageVerificationFailure("", "message_signature_invalid", true)
		}
		message.FromDID, message.FromStableID = encrypted.From.DID, encrypted.From.StableID
		address = encrypted.From.Address
		message.ContentMode = awid.ContentModeEncryptedV2
	} else {
		var signed awid.MessageEnvelope
		if json.Unmarshal([]byte(export.SignedPayload), &signed) != nil {
			return messageVerificationFailure("", "malformed_envelope", true)
		}
		status, err := awid.VerifySignedPayload(export.SignedPayload, export.Signature, signed.FromDID, export.SigningKeyID)
		if err != nil || status != awid.Verified {
			return messageVerificationFailure("", "message_signature_invalid", true)
		}
		message.FromDID, message.FromStableID = signed.FromDID, signed.FromStableID
		message.SignedPayload = export.SignedPayload
		address = signed.From
	}
	message.VerificationStatus = awid.Verified
	return verifySender(ctx, message, func(subject awid.IDChainSubject) (string, error) {
		return exportedMessageKeyDomain(address, export.IDChain, subject)
	}, opts)
}

// verifySender answers who the sender of an authenticated message is, by the
// status that each domain's registry gives now. domainOf names the domain of a
// registered sender.
func verifySender(ctx context.Context, message awid.InboxMessage, domainOf func(awid.IDChainSubject) (string, error), opts verifyOptions) whoAnswer {
	subject := awid.IDChainSubject{ID: message.FromStableID, DIDKey: message.FromDID}
	if subject.ID == "" {
		subject.ID = subject.DIDKey
	}
	if !strings.HasPrefix(subject.ID, "did:aw:") && subject.ID != subject.DIDKey {
		return messageVerificationFailure(subject.ID, "subject_mismatch", true)
	}
	// Reject structurally invalid presentations before any DNS or registry
	// lookup.
	preflight := awid.VerifyIDChain(message.IDChain, subject, nil, "")
	if preflight.Reason != "evidence_unavailable" {
		return whoAnswer{ID: subject.ID, IDChainResult: preflight}
	}
	// The client is anonymous: it reads no identity, team, token or stored
	// registry. Only an explicit registry is trusted for its transport.
	registry := awid.NewAWIDRegistryClient(nil, opts.TXTResolver)
	override := strings.TrimSpace(opts.RegistryURL)
	if override != "" {
		if err := registry.Resolver.TrustRegistryOrigin(override); err != nil {
			return messageVerificationFailure(subject.ID, "evidence_unavailable", false)
		}
	}
	status := awid.NewIDStatusClient(registry, opts.TXTResolver)
	// Every domain's registry is the one its _awid record names, under aw's
	// rule: an explicit registry fills an omitted or frozen one and never
	// contradicts a named one. A route that fails is unavailable.
	status.Route = func(ctx context.Context, domain string) (string, error) {
		authority, err := awid.DiscoverAuthoritativeRegistry(ctx, opts.TXTResolver, domain)
		if err != nil {
			return "", err
		}
		return domainRegistry(authority, override)
	}
	whoOpts := idexchange.WhoOptions{TXTResolver: opts.TXTResolver, Registry: registry, Status: status}
	if strings.HasPrefix(subject.ID, "did:aw:") {
		// An addressless proof supplies its domain through the certificate.
		// DNS selects the registry; only its coherent key response names
		// enrollment.
		domain, err := domainOf(subject)
		if err != nil {
			return messageVerificationFailure(subject.ID, "malformed_envelope", true)
		}
		// With neither address nor chain, the explicit registry is the key
		// route; with none, there is no route.
		registryURL := override
		if domain != "" {
			registryURL, err = status.Route(ctx, domain)
			if err != nil {
				return messageVerificationFailure(subject.ID, "evidence_unavailable", false)
			}
		}
		if registryURL == "" {
			return messageVerificationFailure(subject.ID, "evidence_unavailable", false)
		}
		key, err := registry.ResolveKeyAt(ctx, registryURL, subject.ID)
		if err != nil {
			return messageVerificationFailure(subject.ID, "evidence_unavailable", false)
		}
		entries, err := registry.GetDIDLog(ctx, registryURL, subject.ID)
		if err != nil {
			return messageVerificationFailure(subject.ID, "evidence_unavailable", false)
		}
		head, err := awid.VerifyDidLogEntries(subject.ID, entries, time.Now())
		if err != nil || head == nil || key.DIDAW != subject.ID || head.CurrentDIDKey != key.CurrentDIDKey || key.CurrentDIDKey != subject.DIDKey {
			return messageVerificationFailure(subject.ID, "subject_mismatch", true)
		}
		enrollment := key.IDTreeEnrollmentOf(subject.ID, subject.DIDKey, time.Now())
		whoOpts.ReceivedEnrollment = func(context.Context, string, string) awid.IDTreeEnrollmentResult { return enrollment }
	}
	out, err := executeWhoReceived(ctx, message, whoOpts)
	if err != nil {
		return messageVerificationFailure(subject.ID, "evidence_unavailable", false)
	}
	return out
}

// domainRegistry is aw's DNS-authority rule (cli/go/cmd/aw/registry_authority.go
// registryDNSAuthority): the registry the domain's record names, which an
// explicit registry may fill when the record names none or the frozen
// registry, and may not contradict. Without one, a record that names none
// gives no registry, and the frozen registry is refused (aweb-cli.md §3).
func domainRegistry(authority awid.DomainAuthority, override string) (string, error) {
	named := strings.TrimSpace(authority.RegistryURL)
	if override == "" {
		if registrysel.Frozen(named) {
			return "", &registrysel.FrozenRegistryError{Origin: named, DNSName: authority.DNSName}
		}
		return named, nil
	}
	if named != "" && !registrysel.Frozen(named) && named != override {
		return "", fmt.Errorf("--registry %s contradicts the registry %s that %s names", override, named, authority.DNSName)
	}
	return override, nil
}

// executeWhoReceived is aw's (cli/go/cmd/aw/who_received.go): the sender of
// an authenticated received message, taken from its signed bytes, verified
// through the shared presentation verifier.
func executeWhoReceived(ctx context.Context, message awid.InboxMessage, opts idexchange.WhoOptions) (whoAnswer, error) {
	subject := awid.IDChainSubject{ID: message.FromStableID, DIDKey: message.FromDID}
	if subject.ID == "" {
		subject.ID = subject.DIDKey
	}
	authenticated := message.VerificationStatus.Trusted()
	// Projection metadata may not replace the sender in independently signed
	// bytes.
	if message.SignedPayload != "" && message.ContentMode != awid.ContentModeEncryptedV2 {
		var signed struct {
			FromDID      string `json:"from_did"`
			FromStableID string `json:"from_stable_id"`
		}
		if json.Unmarshal([]byte(message.SignedPayload), &signed) != nil || signed.FromDID != subject.DIDKey || (signed.FromStableID != "" && signed.FromStableID != message.FromStableID) {
			authenticated = false
		}
	}
	if !authenticated {
		invalid := false
		return whoAnswer{ID: subject.ID, IDChainResult: awid.IDChainResult{Outcome: "unknown", Reason: "subject_mismatch", IdentityValid: &invalid}}, nil
	}
	domain := ""
	bundle := message.IDChain
	if bundle != nil {
		// The shared planner validates size, shape and signatures before
		// extraction.
		plan, err := awid.IDStatusRequest(bundle, subject, "")
		if err != nil {
			return whoAnswer{ID: subject.ID, IDChainResult: awid.VerifyIDChain(bundle, subject, nil, "")}, nil
		}
		domain, _ = plan["domain"].(string)
	}
	result, err := idexchange.VerifyPresentation(ctx, subject, bundle, domain, opts)
	if err != nil {
		return whoAnswer{}, err
	}
	return whoAnswer{ID: result.ID, Domain: result.Domain, IDChainResult: result.IDChainResult, Chain: result.Chain}, nil
}

// exportedMessageKeyDomain is aw's: the signed address's domain, else the
// presented certificate's, as a DNS lookup hint, never a registry or a
// trust anchor.
func exportedMessageKeyDomain(address string, chain awid.ReceivedIDChain, subject awid.IDChainSubject) (string, error) {
	if domain, _, ok := strings.Cut(address, "/"); ok && domain != "" {
		return domain, nil
	}
	if chain == nil {
		return "", nil
	}
	plan, err := awid.IDStatusRequest(chain, subject, "")
	if err != nil {
		return "", err
	}
	domain, _ := plan["domain"].(string)
	return domain, nil
}

// uniqueExportMembers is aw's: the original outer names are unique, case
// folding included, before encoding/json's last-wins result is trusted.
func uniqueExportMembers(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	var names []string
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		for _, seen := range names {
			if strings.EqualFold(seen, name) {
				return false
			}
		}
		names = append(names, name)
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	token, err = decoder.Token()
	return err == nil && token == json.Delim('}')
}

func formatVerifiedMessage(v any) string {
	out := v.(whoAnswer)
	if out.IdentityValid != nil && !*out.IdentityValid {
		return fmt.Sprintf("%s\nHuman: invalid (%s)\n", out.ID, out.Reason)
	}
	return formatWhoAnswer(out)
}

// formatWhoAnswer is aw's formatWho (cli/go/cmd/aw/who.go): the nearest
// human, no human, or any other outcome with its reason, then a verified
// chain from its domain.
func formatWhoAnswer(out whoAnswer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", out.ID)
	switch out.Outcome {
	case "nearest_human":
		fmt.Fprintf(&b, "Nearest human: %s\n", *out.HumanID)
	case "no_human":
		fmt.Fprintf(&b, "No human: no human in its chain\n")
	default:
		fmt.Fprintf(&b, "Human: %s (%s)\n", out.Outcome, out.Reason)
		if hint := movedMachineHint(out); hint != "" {
			fmt.Fprintf(&b, "%s\n", hint)
		}
	}
	if len(out.Chain) > 0 {
		fmt.Fprintf(&b, "Chain: %s", out.Domain)
		for _, link := range out.Chain {
			fmt.Fprintf(&b, " -> %s (%s)", link.ID, link.Kind)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// movedMachineHint is the sentence for a local agent still carrying its
// machine's certificate from before the machine was moved to another person
// (aweb machine re-parent; whoAnswer.MachineMoved). Restarting the agent
// gives it the machine's current chain (aweb-fable 609f871c).
func movedMachineHint(who whoAnswer) string {
	if who.MachineMoved {
		return "Its machine was moved to another person after it started; restart this agent to answer to them."
	}
	return ""
}

// exportMailEnvelope is aw's: the one exact message's original signed bytes,
// or its encrypted envelope, with its adjacent ID presentation; nothing is
// reconstructed from the server's projection.
func exportMailEnvelope(messages []awid.InboxMessage, messageID string) (messageExport, error) {
	if len(messages) != 1 || messages[0].MessageID != messageID {
		return messageExport{}, fmt.Errorf("expected one exact message matching --message-id")
	}
	message := messages[0]
	export := messageExport{V: 1, Type: "aweb.message-envelope", IDChain: message.IDChain}
	if message.Encrypted != nil {
		export.EncryptedEnvelope = message.Encrypted
	} else {
		if message.SignedPayload == "" || message.Signature == "" {
			return messageExport{}, fmt.Errorf("message has no original signed envelope to export")
		}
		export.SignedPayload, export.Signature, export.SigningKeyID = message.SignedPayload, message.Signature, message.SigningKeyID
	}
	return export, nil
}
