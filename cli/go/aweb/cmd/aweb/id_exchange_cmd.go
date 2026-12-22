package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

// newIDChildCommand is aw's `id child` group (cmd/aw/id_child.go:40-104 at
// 8a93651be7) for an agent issuer on the standing home, and, with --human, a
// self-held person issuer.
func newIDChildCommand() *cobra.Command {
	child := &cobra.Command{
		Use:   "child",
		Short: "Issue certificates to children of this identity",
		Long: "Issue certificates to children of this standing home's identity, or, with\n" +
			"--human DID --human-domain D, as that self-held person on this machine:\n" +
			"a person invites their registered machine with --subject-id and approves\n" +
			"it at a terminal, confirming its fingerprint.\n\n" +
			"With --as-root --domain D, as the namespace root of D, with the controller\n" +
			"this home holds (`aweb id namespace prepare-controller`): the root invites\n" +
			"a person (--kind human) or an agent, and approves a person at a terminal,\n" +
			"confirming the fingerprint the person told it." + humanSigningHelp,
	}
	var human, humanDomain, rootDomain, rootRegistry string
	var asRoot bool
	child.PersistentFlags().StringVar(&human, "human", "", "Issue as this self-held person (did:aw) on this machine")
	child.PersistentFlags().StringVar(&humanDomain, "human-domain", "", "The person's domain, with --human")
	child.PersistentFlags().BoolVar(&asRoot, "as-root", false, "Issue as the namespace root of --domain, with the controller this home holds")
	child.PersistentFlags().StringVar(&rootDomain, "domain", "", "The namespace, with --as-root")
	child.PersistentFlags().StringVar(&rootRegistry, "registry", "", "With --as-root: the controller's pinned registry origin, when you name it")
	issuer := func(cmd *cobra.Command) (issuerSelection, error) {
		if !asRoot {
			if strings.TrimSpace(rootDomain) != "" || strings.TrimSpace(rootRegistry) != "" {
				return issuerSelection{}, usage("--domain and --registry name the namespace root; use them with --as-root")
			}
			return childIssuerSelection(cmd, human, humanDomain)
		}
		if strings.TrimSpace(human) != "" || strings.TrimSpace(humanDomain) != "" {
			return issuerSelection{}, usage("--as-root and --human name different issuers; choose one")
		}
		home, err := selectedHome(cmd)
		if err != nil {
			return issuerSelection{}, err
		}
		return issuerSelection{Home: home, Root: &rootSelection{
			Domain: rootDomain, Registry: rootRegistry, Terminal: humanAtTerminal,
			Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr(),
		}}, nil
	}

	var kind, recipient, subjectID, inviteBinding string
	var expires time.Duration
	invite := &cobra.Command{
		Use:   "invite",
		Short: "Fix an invitation for one child before it exports its request",
		Long: "Fix an invitation for one child of --kind, and print what the recipient\n" +
			"needs to export its request: invitation ID, parent, domain, kind and expiry.\n" +
			"--recipient is your private note of who it is for; it is never exported.\n" +
			"An invitation expires after --expires (7 days by default).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedInvite(cmd, inviteBinding, kind, recipient, expires)
			}
			if !asRoot && strings.TrimSpace(human) == "" {
				if err := inviteNeedsThePerson(cmd, subjectID); err != nil {
					return err
				}
			}
			sel, err := issuer(cmd)
			if err != nil {
				return err
			}
			out, err := executeIDChildInvite(cmd.Context(), sel, idChildInviteRequest{Kind: kind, Recipient: recipient, SubjectID: subjectID, Expires: expires, Resolver: &awid.NetTXTResolver{}})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDChildInvite)
		},
	}
	invite.Flags().StringVar(&kind, "kind", "", "Kind of the child: agent, or, with --as-root, human or agent")
	invite.Flags().StringVar(&recipient, "recipient", "", "Your private note of who the invitation is for")
	invite.Flags().DurationVar(&expires, "expires", 7*24*time.Hour, "How long the invitation stays open")
	invite.Flags().StringVar(&inviteBinding, "expected-binding-file", "", "A seat binding's invite effect: fix the bound machine's invitation for its seat once")
	invite.Flags().StringVar(&subjectID, "subject-id", "", "With --human: the registered did:aw of the machine this person signs for")

	var receiveBinding string
	receive := &cobra.Command{
		Use:   "receive <request-file|->",
		Short: "Receive a child's request against one of your invitations",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedReceive(cmd, receiveBinding, args[0])
			}
			sel, err := issuer(cmd)
			if err != nil {
				return err
			}
			raw, err := readExchangeFile(args[0])
			if err != nil {
				return err
			}
			out, err := executeIDChildReceive(cmd.Context(), sel, raw, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDChildRequest)
		},
	}

	receive.Flags().StringVar(&receiveBinding, "expected-binding-file", "", "A seat binding's receive effect: keep the seat's request once")

	pending := &cobra.Command{
		Use:   "pending",
		Short: "List the requests bound to your invitations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sel, err := issuer(cmd)
			if err != nil {
				return err
			}
			listed, err := listIDChildRequests(cmd.Context(), sel)
			if err != nil {
				return err
			}
			return printOutput(cmd, listed, formatIDChildPending)
		},
	}

	show := &cobra.Command{
		Use:   "show <request-id>",
		Short: "Show one received request and the fingerprint of its key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sel, err := issuer(cmd)
			if err != nil {
				return err
			}
			out, err := showIDChildRequest(cmd.Context(), sel, args[0])
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDChildRequest)
		},
	}

	var out, approveBinding string
	approve := &cobra.Command{
		Use:   "approve <request-id>",
		Short: "Sign the certificate for one received request",
		Long: "Sign the certificate for one received request and write the response\n" +
			"(--out, or stdout), under this identity's own current verified chain.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedApprove(cmd, approveBinding, args[0], out)
			}
			sel, err := issuer(cmd)
			if err != nil {
				return err
			}
			response, err := executeIDChildApprove(cmd.Context(), sel, args[0], &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return writeExchangeFile(cmd, out, response)
		},
	}
	approve.Flags().StringVar(&out, "out", "-", "Where to write the response (- for stdout)")
	approve.Flags().StringVar(&approveBinding, "expected-binding-file", "", "A seat binding's approve effect: sign the seat's certificate once, answering its response on stdout")

	refuse := &cobra.Command{
		Use:   "refuse <request-id>",
		Short: "Refuse one received request without signing",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sel, err := issuer(cmd)
			if err != nil {
				return err
			}
			if err := executeIDChildRefuse(cmd.Context(), sel, args[0]); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Refused %s; nothing was signed.\n", args[0])
			return err
		},
	}

	child.AddCommand(invite, receive, pending, show, approve, refuse)
	return child
}

// newIDParentCommand is aw's `id parent` group (cmd/aw/id_parent.go:40-88)
// for the standing home, and, for a request with --human, a person prepared
// on this machine asking the namespace root for their first certificate.
func newIDParentCommand() *cobra.Command {
	parent := &cobra.Command{Use: "parent", Short: "Request and import this identity's certificate from a parent"}

	var invitationID, parentID, requestDomain, out, human, humanDomain, requestBinding string
	var rootParent bool
	request := &cobra.Command{
		Use:   "request",
		Short: "Write a signed request for your certificate against a parent's invitation",
		Long: "Write a signed request for this seat's certificate to --out, against the\n" +
			"invitation your parent fixed, and print its summary. Tell your parent the\n" +
			"fingerprint through a different trusted channel.\n\n" +
			"With --human DID --human-domain D --root-parent, the person prepared on this\n" +
			"machine by `aweb id human init` asks the namespace root of D for their first\n" +
			"certificate. With --root-parent and no --human, this home's local did:key\n" +
			"seat asks the namespace root of --domain for its certificate." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(out) == "" || out == "-" {
				return usage("--out is required: the file to write the request to")
			}
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedRequest(cmd, requestBinding, requestDomain, invitationID, parentID, out)
			}
			sel, err := childIssuerSelection(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			summary, raw, err := executeIDParentRequest(sel.Home, idParentRequestInput{InvitationID: invitationID, Parent: parentID, Domain: requestDomain, RootParent: rootParent, Person: sel.Person})
			if err != nil {
				return err
			}
			if err := writeExchangeFile(cmd, out, raw); err != nil {
				return err
			}
			return printOutput(cmd, summary, formatIDParentRequest)
		},
	}
	request.Flags().StringVar(&invitationID, "invitation-id", "", "Invitation ID the parent gave you")
	request.Flags().StringVar(&parentID, "parent", "", "did:aw or did:key of the parent identity")
	request.Flags().StringVar(&requestDomain, "domain", "", "Namespace of the parent's invitation")
	request.Flags().StringVar(&out, "out", "", "File to write the request to")
	request.Flags().StringVar(&human, "human", "", "Request as this person (did:aw) prepared on this machine")
	request.Flags().StringVar(&humanDomain, "human-domain", "", "The person's domain, with --human")
	request.Flags().StringVar(&requestBinding, "expected-binding-file", "", "A seat binding's request effect: keep the seat's request once and publish only its bytes")
	request.Flags().BoolVar(&rootParent, "root-parent", false, "The parent is the namespace root: of the person's domain with --human, else of --domain for this home's local seat")

	var importDomain, registry, importHuman, importHumanDomain, importBinding string
	importCmd := &cobra.Command{
		Use:   "import <response-file|->",
		Short: "Import your parent's response and install your certificate",
		Long: "Verify the parent's response against the retained request and install the\n" +
			"chain. On a home with no registry, --registry names the one to check it at\n" +
			"and pins it.\n\n" +
			"With --human DID --human-domain D, the person prepared on this machine\n" +
			"imports the certificate their namespace root issued and registers it with\n" +
			"their own key, at the registry the _awid record for D names, or at\n" +
			"--registry when the record names none. A retry registers only there." + humanSigningHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedImport(cmd, importBinding, args[0], importDomain, registry)
			}
			sel, err := childIssuerSelection(cmd, importHuman, importHumanDomain)
			if err != nil {
				return err
			}
			raw, err := readExchangeFile(args[0])
			if err != nil {
				return err
			}
			imported, err := executeIDParentImport(cmd.Context(), sel.Home, raw, idParentImportInput{Domain: importDomain, Registry: registry, Person: sel.Person, Resolver: &awid.NetTXTResolver{}})
			if err != nil {
				return err
			}
			return printOutput(cmd, imported, func(any) string {
				return fmt.Sprintf("Installed the certificate of %s.\n", imported.ID)
			})
		},
	}
	importCmd.Flags().StringVar(&importDomain, "domain", "", "Namespace of the parent's invitation")
	importCmd.Flags().StringVar(&registry, "registry", "", "Registry to check the chain at and pin, on a home that records none")
	importCmd.Flags().StringVar(&importHuman, "human", "", "Import as this person (did:aw) prepared on this machine")
	importCmd.Flags().StringVar(&importHumanDomain, "human-domain", "", "The person's domain, with --human")
	importCmd.Flags().StringVar(&importBinding, "expected-binding-file", "", "A seat binding's import effect: install the seat's response once")

	parent.AddCommand(request, importCmd)
	return parent
}

func formatIDChildInvite(v any) string {
	out := v.(idChildInviteOutput)
	return fmt.Sprintf("Invitation:  %s\nParent:      %s %v\nDomain:      %s\nKind:        %s\nExpires:     %s\n\nSend the recipient these values; they export their request against them.\n",
		out.InvitationID, out.Parent["kind"], out.Parent["id"], out.Domain, out.Kind, out.ExpiresAt)
}

func formatIDChildRequest(v any) string {
	out := v.(idChildRequestOutput)
	var sb strings.Builder
	fmt.Fprintf(&sb, "Request:     %s (%s, %s)\n", out.RequestID, out.Operation, out.State)
	if out.Purpose != "" {
		fmt.Fprintf(&sb, "Purpose:     %s\n", out.Purpose)
	}
	fmt.Fprintf(&sb, "Recipient:   %s (your private note)\n", out.Recipient)
	fmt.Fprintf(&sb, "Child:       %s\n", out.ID)
	fmt.Fprintf(&sb, "Kind:        %s\n", out.Kind)
	fmt.Fprintf(&sb, "Parent:      %s %v\n", out.Parent["kind"], out.Parent["id"])
	fmt.Fprintf(&sb, "Domain:      %s\n", out.Domain)
	fmt.Fprintf(&sb, "Invitation:  %s (expires %s)\n", out.InvitationID, out.ExpiresAt)
	fmt.Fprintf(&sb, "Fingerprint: %s\n", out.Fingerprint)
	if out.InvitationVoid {
		sb.WriteString("Invitation:  VOID (a different key was presented)\n")
	}
	if out.CertificateID != "" {
		fmt.Fprintf(&sb, "Certificate: %s\n", out.CertificateID)
	}
	return sb.String()
}

func formatIDChildPending(v any) string {
	listed := v.([]awid.IDChildRequest)
	if len(listed) == 0 {
		return "No received requests.\n"
	}
	var sb strings.Builder
	for _, r := range listed {
		void := ""
		if r.InvitationVoid {
			void = " invitation void"
		}
		fmt.Fprintf(&sb, "%s  %-6s %-8s %-6s %s%s\n", r.RequestID, r.Operation, r.State, r.Kind, r.ID, void)
		if r.CertificateID != "" {
			fmt.Fprintf(&sb, "    certificate %s\n", r.CertificateID)
		}
	}
	return sb.String()
}

func formatIDParentRequest(v any) string {
	out := v.(idParentRequestOutput)
	return fmt.Sprintf("Request %s for %s (%s).\nTell your parent this fingerprint through a different trusted channel: %s\n", out.RequestID, out.ID, out.Kind, out.Fingerprint)
}

const humanSigningHelp = "\n\nWhen acting as a person, the first signature asks once for the selected person's\nkeychain passphrase at a real terminal. Each signature that key makes is\ndescribed; it stays in memory for this command, including confirmation waits, and is wiped\non success, error or interruption. Another command asks again."

// childIssuerSelection is the issuer the flags select: the self-held person
// --human names, at this terminal, or else the selected standing home.
func childIssuerSelection(cmd *cobra.Command, human, humanDomain string) (issuerSelection, error) {
	if strings.TrimSpace(human) == "" && strings.TrimSpace(humanDomain) == "" {
		home, err := selectedHome(cmd)
		if err != nil {
			return issuerSelection{}, err
		}
		return issuerSelection{Home: home}, nil
	}
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		return issuerSelection{}, usage("--human conflicts with --identity-home; select one issuer")
	}
	return issuerSelection{Person: &personSelection{
		ID: human, Domain: humanDomain, Keychain: awconfig.HumanKeychain{},
		Prompt: awid.TerminalPassphrasePrompt(), Terminal: humanAtTerminal,
		Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr(),
	}}, nil
}

// inviteNeedsThePerson refuses an invitation that names a registered ID with
// --subject-id where no home is selected and a person is in use on this
// machine: a person signs for a registered ID with --human, so it says that
// form for them, in place of how to start an agent.
func inviteNeedsThePerson(cmd *cobra.Command, subjectID string) error {
	subjectID = strings.TrimSpace(subjectID)
	if subjectID == "" {
		return nil
	}
	home, err := resolveHome(cmd)
	if err != nil || !noHome(home) {
		return nil
	}
	selection, err := personlocal.Selected()
	if err != nil {
		return nil
	}
	return usage("--subject-id needs the person who signs for it. As the person in use here: aweb id child invite --human %s --human-domain %s --kind agent --subject-id %s",
		selection.ID, selection.Domain, subjectID)
}
