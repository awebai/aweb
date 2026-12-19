package main

import (
	"fmt"
	"net/http"
	"net/url"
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
	var domains bool
	list := &cobra.Command{
		Use:   "list",
		Short: "List contacts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			if domains {
				var response struct {
					Domains []string `json:"domains"`
				}
				if err := c.Client.Client.Get(ctx, contactDomainsPath, &response); err != nil {
					return err
				}
				return printOutput(cmd, response, func(any) string {
					if len(response.Domains) == 0 {
						return "No domain contacts.\n"
					}
					return "- " + strings.Join(response.Domains, "\n- ") + "\n"
				})
			}
			resp, err := c.Client.Client.ListContacts(ctx)
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, formatContactsList)
		},
	}
	list.Flags().BoolVar(&domains, "domains", false, "List approved organization domains")
	contacts.AddCommand(list)
	var label, addDomain string
	add := &cobra.Command{
		Use:   "add <address> | --domain <domain>",
		Short: "Add a contact",
		Args:  contactDomainArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("domain") && cmd.Flags().Changed("label") {
				return usage("--label applies to an exact address")
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			if cmd.Flags().Changed("domain") {
				domain, err := normalizeNamespaceDomain(addDomain)
				if err != nil {
					return err
				}
				request := contactDomain{Domain: domain}
				var response contactDomain
				if err := c.Client.Client.Post(ctx, contactDomainsPath, request, &response); err != nil {
					return err
				}
				return printOutput(cmd, response, func(any) string {
					return fmt.Sprintf("Added domain contact %s\n", response.Domain)
				})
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
	add.Flags().StringVar(&addDomain, "domain", "", "Opt in to the exact verified organization domain")
	contacts.AddCommand(add)
	var removeDomain string
	remove := &cobra.Command{
		Use:   "remove <address> | --domain <domain>",
		Short: "Remove a contact by address or organization domain",
		Args:  contactDomainArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			if cmd.Flags().Changed("domain") {
				domain, err := normalizeNamespaceDomain(removeDomain)
				if err != nil {
					return err
				}
				var response awid.ContactDeleteResponse
				if err := c.Client.Client.Do(ctx, http.MethodDelete, contactDomainsPath+"/"+url.PathEscape(domain), nil, &response); err != nil {
					return err
				}
				return printOutput(cmd, response, func(any) string {
					return fmt.Sprintf("Removed domain contact %s\n", domain)
				})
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
	}
	remove.Flags().StringVar(&removeDomain, "domain", "", "Withdraw the opt-in for this exact organization domain")
	contacts.AddCommand(remove)
	return contacts
}

const contactDomainsPath = "/v1/contacts/domains"

type contactDomain struct {
	Domain string `json:"domain"`
}

func contactDomainArgs(cmd *cobra.Command, args []string) error {
	if !cmd.Flags().Changed("domain") {
		return cobra.ExactArgs(1)(cmd, args)
	}
	return cobra.NoArgs(cmd, args)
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
