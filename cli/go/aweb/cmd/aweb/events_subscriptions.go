package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// appEventSubscription is one subscription as the service shows it.
type appEventSubscription struct {
	SubscriptionID string `json:"subscription_id"`
	Type           string `json:"type"`
	ResourceRef    string `json:"resource_ref,omitempty"`
	DeliveryIntent string `json:"delivery_intent"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// of is the subscription's resource, for a line of text.
func (s appEventSubscription) of() string {
	if s.ResourceRef == "" {
		return ""
	}
	return " for " + s.ResourceRef
}

// addSubscriptionCommands adds the agent's own app event subscriptions: aw's
// `events subscribe` (cli/go/cmd/aw/app_events.go:137-187), with the list and
// the way back that docs/app-events.md states.
func addSubscriptionCommands(events *cobra.Command) {
	var intent, resource, dropped string
	subscribe := &cobra.Command{
		Use:   "subscribe APP/TYPE",
		Short: "Have an installed app's event reach this agent",
		Long: "Have an installed app's event reach this agent.\n\n" +
			"The subscription is the agent's, in its team: every later run of a permanent\n" +
			"agent has it too, until it is taken back with `aweb events unsubscribe`.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if intent != "" && !slices.Contains(awid.AppEventIntents, intent) {
				return usage("--intent must be wake, steer or ambient")
			}
			var made appEventSubscription
			if err := callSubscriptions(cmd, awid.AppEventSubscriptionCall{Action: awid.AppEventSubscribe, Type: args[0], ResourceRef: resource, DeliveryIntent: intent}, &made); err != nil {
				return err
			}
			return printOutput(cmd, made, func(any) string {
				return fmt.Sprintf("Subscribed to %s%s (%s)\n", made.Type, made.of(), made.DeliveryIntent)
			})
		},
	}
	subscribe.Flags().StringVar(&intent, "intent", "", "How it reaches the agent: wake, steer or ambient (default: the app's own)")
	subscribe.Flags().StringVar(&resource, "resource", "", "Only for this one resource of the app")
	unsubscribe := &cobra.Command{
		Use:   "unsubscribe APP/TYPE",
		Short: "Take back this agent's subscription to an app's event",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var gone appEventSubscription
			if err := callSubscriptions(cmd, awid.AppEventSubscriptionCall{Action: awid.AppEventUnsubscribe, Type: args[0], ResourceRef: dropped}, &gone); err != nil {
				return err
			}
			return printOutput(cmd, gone, func(any) string { return fmt.Sprintf("Unsubscribed from %s%s\n", gone.Type, gone.of()) })
		},
	}
	unsubscribe.Flags().StringVar(&dropped, "resource", "", "The subscription for this one resource")
	list := &cobra.Command{
		Use:   "subscriptions",
		Short: "List this agent's app event subscriptions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var all struct {
				Subscriptions []appEventSubscription `json:"subscriptions"`
			}
			if err := callSubscriptions(cmd, awid.AppEventSubscriptionCall{Action: awid.AppEventList}, &all); err != nil {
				return err
			}
			return printOutput(cmd, all, func(any) string {
				if len(all.Subscriptions) == 0 {
					return "No app event subscriptions.\n"
				}
				var out strings.Builder
				table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
				_, _ = fmt.Fprintln(table, "TYPE\tRESOURCE\tINTENT")
				for _, s := range all.Subscriptions {
					_, _ = fmt.Fprintf(table, "%s\t%s\t%s\n", s.Type, firstNonEmpty(s.ResourceRef, "every one"), s.DeliveryIntent)
				}
				_ = table.Flush()
				return out.String()
			})
		},
	}
	events.AddCommand(subscribe, unsubscribe, list)
}

// callSubscriptions makes one call about the selected agent's subscriptions.
func callSubscriptions(cmd *cobra.Command, call awid.AppEventSubscriptionCall, out any) error {
	if _, _, _, err := call.Request(); err != nil {
		return usage("the event is APP/TYPE, such as folio/doc.changed")
	}
	home, err := selectedMessagingHome(cmd)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), awid.APITimeout())
	defer cancel()
	client, _, err := teamOrSeatClient(ctx, home, selectedTeam(cmd), newTeamClient)
	if err != nil {
		return err
	}
	err = client.AppEventSubscriptions(ctx, call, out)
	var refused *awid.CustodyError
	if errors.As(err, &refused) {
		return withErrorCode(refused.Code, err)
	}
	return err
}
