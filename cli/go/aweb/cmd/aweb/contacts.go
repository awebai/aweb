package main

import (
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// newContactsCmd is aw's `contacts` (cli/go/cmd/aw/contacts.go:13-108) on the
// selected home's team client: list, add and remove the selected identity's
// own contacts, by exact address. The service binds a contact to the
// address's identity; contacts-only admits only exact active contacts
// (docs/identity-messaging-contract.md:90-123).
func newContactsCmd() *cobra.Command {
	contacts := &cobra.Command{Use: "contacts", Short: "Manage contacts"}
	contacts.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List contacts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			resp, err := c.Client.Client.ListContacts(ctx)
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, formatContactsList)
		},
	})
	var label string
	add := &cobra.Command{
		Use:   "add <address>",
		Short: "Add a contact",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			resp, err := c.Client.Client.CreateContact(ctx, &awid.ContactCreateRequest{
				ContactAddress: args[0],
				Label:          label,
			})
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, formatContactAdd)
		},
	}
	add.Flags().StringVar(&label, "label", "", "Label for the contact")
	contacts.AddCommand(add)
	contacts.AddCommand(&cobra.Command{
		Use:   "remove <address>",
		Short: "Remove a contact by address",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			// The contact's id is found by its exact address among this
			// identity's own contacts.
			list, err := c.Client.Client.ListContacts(ctx)
			if err != nil {
				return err
			}
			address := args[0]
			var contactID string
			for _, contact := range list.Contacts {
				if contact.ContactAddress == address {
					contactID = contact.ContactID
					break
				}
			}
			if contactID == "" {
				return fmt.Errorf("contact not found: %s", address)
			}
			resp, err := c.Client.Client.DeleteContact(ctx, contactID)
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, func(any) string {
				return fmt.Sprintf("Removed contact %s\n", address)
			})
		},
	})
	return contacts
}

// formatContactsList is aw's (cli/go/cmd/aw/format.go:810-824).
func formatContactsList(v any) string {
	resp := v.(*awid.ContactListResponse)
	if len(resp.Contacts) == 0 {
		return "No contacts.\n"
	}
	var sb strings.Builder
	for _, c := range resp.Contacts {
		label := ""
		if c.Label != "" {
			label = " [" + c.Label + "]"
		}
		sb.WriteString(fmt.Sprintf("- %s%s\n", c.ContactAddress, label))
	}
	return sb.String()
}

// formatContactAdd is aw's (cli/go/cmd/aw/format.go:826-829).
func formatContactAdd(v any) string {
	resp := v.(*awid.ContactCreateResponse)
	return fmt.Sprintf("Added contact %s\n", resp.ContactAddress)
}
