package foundercli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/internal/founderauth"
	"github.com/awebai/aw/internal/personlocal"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func AddAuthFlags(cmd *cobra.Command) {
	cmd.Flags().String("service", founderauth.DefaultOrigin, "Hosted founder service origin for this sign-in")
	cmd.Flags().String("auth-home", "", "Protected retained email sign-in home (default per service/address in user state)")
	cmd.Flags().String("registry", "", "Explicit modern registry pin for the hosted identity")
}
func authOptions(cmd *cobra.Command, address string) (founderauth.Options, error) {
	get := func(flag string) string { s, _ := cmd.Flags().GetString(flag); return s }
	o := founderauth.Options{Origin: get("service"), Address: address, Home: get("auth-home"), Registry: get("registry")}
	if address != "" {
		return o, nil
	}
	s, err := personlocal.Selected()
	if err != nil {
		return o, err
	}
	if s.Kind != "hosted" {
		return o, fmt.Errorf("the selected own-domain person has no hosted login session; its key and membership are unchanged")
	}
	if cmd.Flags().Changed("service") && o.Origin != s.Origin {
		return o, fmt.Errorf("the selected sign-in belongs to another service; supply its ADDRESS explicitly")
	}
	o.Origin, o.Address, o.Home, o.Registry, o.IssuerDomain = s.Origin, s.Address, s.Home, s.Registry, s.Domain
	return o, nil
}
func codeReader(cmd *cobra.Command) func(context.Context) (string, error) {
	input := cmd.InOrStdin()
	reader := bufio.NewReader(io.LimitReader(input, 128))
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if _, err := fmt.Fprint(cmd.ErrOrStderr(), "Enter the eight-digit code from the email in this initiating CLI: "); err != nil {
			return "", err
		}
		if file, ok := input.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
			raw, err := term.ReadPassword(int(file.Fd()))
			fmt.Fprintln(cmd.ErrOrStderr())
			if err != nil {
				return "", err
			}
			defer clear(raw)
			return strings.TrimSpace(string(raw)), nil
		}
		line, err := reader.ReadString('\n')
		if err != nil && !(err == io.EOF && line != "") {
			return "", fmt.Errorf("enter the emailed code on stdin in this initiating CLI; the original attempt is retained: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
}
func writeAuth(cmd *cobra.Command, result founderauth.IdentityResult, err error) error {
	code, message := "identity_registered", "Registered human identity and current account binding verified."
	if err != nil {
		result.Status = "pending"
		code = "sign_in_pending"
		message = err.Error()
		var refusal *founderauth.Error
		if errors.As(err, &refusal) {
			result.Status = "failed"
			if refusal.Status == 202 {
				result.Status = "pending"
			}
			code = refusal.Code
		}
	}
	asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
	if asJSON {
		raw, e := json.Marshal(result)
		if e != nil {
			return e
		}
		var answer map[string]any
		if e := json.Unmarshal(raw, &answer); e != nil {
			return e
		}
		answer["code"], answer["message"] = code, message
		if e := json.NewEncoder(cmd.OutOrStdout()).Encode(answer); e != nil {
			return e
		}
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", result.Status, message)
		if result.Status == "registered" {
			fmt.Fprintf(cmd.OutOrStdout(), "Identity: %s\n", result.ID)
		}
	}
	return err
}
func RunEmailLogin(cmd *cobra.Command, address string) error {
	options, err := authOptions(cmd, address)
	if err != nil {
		return err
	}
	budget := 10 * time.Minute
	if flag := cmd.Flags().Lookup("timeout"); flag != nil {
		budget, _ = cmd.Flags().GetDuration("timeout")
	}
	if budget <= 0 {
		return fmt.Errorf("--timeout must be positive; no sign-in started")
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), budget)
	defer cancel()
	p, err := founderauth.Open(options)
	if err != nil {
		return err
	}
	defer p.Close()
	result := founderauth.IdentityResult{Status: "pending", ID: p.ID(), Key: p.Key(), CreationGrade: "unproved"}
	if err := p.LoginSession(ctx, codeReader(cmd)); err != nil {
		return writeAuth(cmd, result, err)
	}
	result, err = p.WaitEnrollment(ctx, func() {
		fmt.Fprintln(cmd.ErrOrStderr(), "Waiting for the issuer to finish your retained enrollment request…")
	})
	return writeAuth(cmd, result, err)
}
func RunEmailStatus(cmd *cobra.Command, address string) error {
	options, err := authOptions(cmd, address)
	if err != nil {
		return err
	}
	p, err := founderauth.OpenExisting(options)
	if err != nil {
		return err
	}
	defer p.Close()
	result, err := p.Status(cmd.Context())
	return writeAuth(cmd, result, err)
}
func RunEmailLogout(cmd *cobra.Command, address string) error {
	options, err := authOptions(cmd, address)
	if err != nil {
		return err
	}
	p, err := founderauth.OpenExisting(options)
	if err != nil {
		return err
	}
	defer p.Close()
	if err := p.Logout(cmd.Context()); err != nil {
		return err
	}
	asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
	if asJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"status": "signed_out", "message": "Hosted session revoked; the original person key and membership records are retained."})
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), "Hosted session revoked. Your original person key and membership records are retained.")
	return err
}
func NewAuthCommand() *cobra.Command {
	auth := &cobra.Command{Use: "auth", Short: "Sign in from this CLI with a code sent by email"}
	login := &cobra.Command{Use: "login ADDRESS", Short: "Sign in and register your self-held identity without a dashboard", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error { return RunEmailLogin(cmd, args[0]) }}
	login.Flags().Duration("timeout", 10*time.Minute, "Maximum time to wait for email and original issuance")
	status := &cobra.Command{Use: "status [ADDRESS]", Short: "Verify the selected hosted login and current identity", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		address := ""
		if len(args) > 0 {
			address = args[0]
		}
		return RunEmailStatus(cmd, address)
	}}
	logout := &cobra.Command{Use: "logout [ADDRESS]", Short: "Revoke this hosted session and retain your identity", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		address := ""
		if len(args) > 0 {
			address = args[0]
		}
		return RunEmailLogout(cmd, address)
	}}
	for _, cmd := range []*cobra.Command{login, status, logout} {
		AddAuthFlags(cmd)
		auth.AddCommand(cmd)
	}
	return auth
}
