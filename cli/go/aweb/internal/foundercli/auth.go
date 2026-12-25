package foundercli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func AddAuthFlags(cmd *cobra.Command) {
	cmd.Flags().String("service", founderauth.DefaultOrigin, "Hosted founder service origin for this sign-in")
	cmd.Flags().String("auth-home", "", "Where this machine keeps your email sign-in (default: one for each service and email)")
	cmd.Flags().String("registry", "", "The registry that holds your ID, when it is not the one the service names")
}

// errSelectedFounder is a hosted command's refusal of an own-domain founder
// in use: it needs a sign-in with an email address.
var errSelectedFounder = errors.New("the selected own-domain person has no hosted login session; its key and membership are unchanged")

// selectionConflict is a sign-in flag that names another sign-in than the
// one in use. Its text is for commands that take ADDRESS.
type selectionConflict struct{ flag, text string }

func (e *selectionConflict) Error() string { return e.text }

func authOptions(cmd *cobra.Command, address string) (founderauth.Options, error) {
	get := func(flag string) string { s, _ := cmd.Flags().GetString(flag); return s }
	o := founderauth.Options{Origin: get("service"), Address: address, Home: get("auth-home"), Registry: get("registry"), Show: cmd.ErrOrStderr()}
	if address != "" {
		return o, nil
	}
	s, err := personlocal.SignedIn()
	if err != nil {
		return o, err
	}
	if s.Kind != "hosted" {
		return o, errSelectedFounder
	}
	if cmd.Flags().Changed("service") && !awid.SameRegistryOrigin(o.Origin, s.Origin) {
		return o, &selectionConflict{flag: "service", text: "the selected sign-in belongs to another service; supply its ADDRESS explicitly"}
	}
	if cmd.Flags().Changed("registry") && !awid.SameRegistryOrigin(o.Registry, s.Registry) {
		return o, &selectionConflict{flag: "registry", text: "the selected sign-in has another registry pin; supply its ADDRESS explicitly"}
	}
	if cmd.Flags().Changed("auth-home") {
		home, err := filepath.Abs(o.Home)
		if err != nil || home != s.Home {
			return o, &selectionConflict{flag: "auth-home", text: "the selected sign-in has another protected home; supply its ADDRESS explicitly"}
		}
	}
	o.Origin, o.Address, o.Home, o.Registry, o.Domain = s.Origin, s.Address, s.Home, s.Registry, s.Domain
	return o, nil
}
func codeReader(cmd *cobra.Command, address string) func(context.Context) (string, error) {
	input := cmd.InOrStdin()
	reader := bufio.NewReader(io.LimitReader(input, 128))
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		// The first-run analysis, J3: what was sent, and that typing does
		// not show at a terminal.
		file, ok := input.(*os.File)
		atTerminal := ok && term.IsTerminal(int(file.Fd()))
		prompt := fmt.Sprintf("We emailed an 8-digit code to %s. Type it here: ", address)
		if atTerminal {
			prompt = fmt.Sprintf("We emailed an 8-digit code to %s. Type it here (it does not show as you type): ", address)
		}
		if _, err := fmt.Fprint(cmd.ErrOrStderr(), prompt); err != nil {
			return "", err
		}
		// The read ends with the command's deadline: a person who walks
		// away, or input that stays open, does not keep the sign-in lock.
		if atTerminal {
			fd := int(file.Fd())
			code, err := founderauth.ReadUntil(ctx, fd, func() (string, error) {
				raw, err := term.ReadPassword(fd)
				defer clear(raw)
				if err != nil {
					return "", err
				}
				return strings.TrimSpace(string(raw)), nil
			})
			fmt.Fprintln(cmd.ErrOrStderr())
			return code, err
		}
		return founderauth.ReadUntil(ctx, -1, func() (string, error) {
			line, err := reader.ReadString('\n')
			if err != nil && !(err == io.EOF && line != "") {
				return "", founderauth.ErrNoTerminal
			}
			return strings.TrimSpace(line), nil
		})
	}
}

// writeAuth reports a sign-in, and how to give each organization of without
// its directory here. A failure is said once, by the caller's error.
func writeAuth(cmd *cobra.Command, address string, result founderauth.IdentityResult, err error, without ...founderauth.Organisation) error {
	code, message := "identity_registered", "Registered human identity and current account binding verified."
	if address == "" {
		message = "Selected own-domain founder and current registration verified."
	} else if result.Status == founderauth.StatusAccount {
		code, message = "signed_in_without_id", "Signed in. This account has no ID yet: it comes with its first organization."
	}
	if err != nil {
		result.Status = "failed"
		code = "sign_in_unavailable"
		message = err.Error()
		if address == "" {
			code = "founder_status_unavailable"
			var refusal *orgcreate.Error
			if errors.As(err, &refusal) {
				code = refusal.Code
			}
		}
		var refusal *founderauth.Error
		if errors.As(err, &refusal) {
			result.Status = "failed"
			if refusal.Status == 202 {
				result.Status = "pending"
			}
			code = refusal.Code
		}
		var selection *personlocal.SelectionError
		if errors.As(err, &selection) {
			code = selection.Code
		}
	}
	if err == nil && result.Selection != nil {
		message += " " + result.Selection.Message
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
	} else if err == nil {
		if address == "" {
			fmt.Fprintf(cmd.OutOrStdout(), "Signed in as the founder of %s.\n", result.Domain)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Signed in as %s.\n", address)
		}
		if result.Selection != nil {
			fmt.Fprintln(cmd.OutOrStdout(), result.Selection.Message)
		}
		for _, o := range without {
			fmt.Fprintf(cmd.OutOrStdout(), "\n%s:\n\n  %s\n", DirectoryStep(o), DirectoryCommand(o))
		}
	}
	return err
}

// afterSignIn is the next step after an email sign-in of an account with no
// ID that became the one in use (the first-run analysis, J5): the sign-in
// made an account only, and the person's ID comes with their first
// organization, made here or the one that invited them. A sign-in that
// another one outranks says how to switch instead, in its advisory.
const afterSignIn = "You have no ID yet: it comes with your first organization. " + personlocal.MakeFirstOrganization + "\n\n" +
	"If you were invited to one instead, run the command your invitation gives.\n"

func runEmailLogin(cmd *cobra.Command, address string, resolver awid.TXTResolver) error {
	options, err := authOptions(cmd, address)
	if err != nil {
		return err
	}
	options.Resolver = resolver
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
	result := founderauth.IdentityResult{Status: "pending", CreationGrade: "unproved"}
	if err := p.LoginSession(ctx, codeReader(cmd, options.Address)); err != nil {
		return writeAuth(cmd, options.Address, result, err)
	}
	result, err = p.Finish(ctx)
	var without []founderauth.Organisation
	if err == nil && result.Selection == nil && result.Status != founderauth.StatusAccount {
		without = undirected(ctx, p)
		commands := make([]string, len(without))
		for i, o := range without {
			commands[i] = DirectoryCommand(o)
		}
		result.Next = strings.Join(commands, "\n")
	}
	if err := writeAuth(cmd, options.Address, result, err, without...); err != nil {
		return err
	}
	if asJSON, _ := cmd.Root().PersistentFlags().GetBool("json"); !asJSON && result.Selection == nil && result.Status == founderauth.StatusAccount {
		fmt.Fprint(cmd.OutOrStdout(), afterSignIn)
	}
	return nil
}

func runAuthStatus(cmd *cobra.Command, address string, resolver awid.TXTResolver) error {
	if address == "" {
		selection, err := personlocal.SignedIn()
		if err != nil {
			return err
		}
		if selection.Kind == "founder" {
			for _, flag := range []string{"service", "registry", "auth-home"} {
				if cmd.Flags().Changed(flag) {
					return fmt.Errorf("--%s selects hosted custody; supply ADDRESS explicitly", flag)
				}
			}
			key, err := orgcreate.FounderStatus(cmd.Context(), selection, resolver)
			return writeAuth(cmd, "", founderauth.IdentityResult{
				Status: "registered", ID: selection.ID, Key: key, Domain: selection.Domain, Registry: selection.Registry, CreationGrade: "unproved",
			}, err)
		}
	}
	options, err := authOptions(cmd, address)
	if err != nil {
		return err
	}
	options.Resolver = resolver
	p, err := founderauth.OpenExisting(options)
	if err != nil {
		return err
	}
	defer p.Close()
	result, err := p.Status(cmd.Context())
	if err := writeAuth(cmd, options.Address, result, err); err != nil {
		return err
	}
	if asJSON, _ := cmd.Root().PersistentFlags().GetBool("json"); !asJSON {
		if result.Status == founderauth.StatusAccount {
			fmt.Fprint(cmd.OutOrStdout(), afterSignIn)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Your ID is %s.\n", result.ID)
		}
	}
	return nil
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
	_, err = fmt.Fprintln(cmd.OutOrStdout(), "Signed out. Your ID and your teams are kept.")
	return err
}
func NewAuthCommand(resolver awid.TXTResolver) *cobra.Command {
	auth := &cobra.Command{Use: "auth", Short: "Sign in with a code sent to your email"}
	login := &cobra.Command{Use: "login ADDRESS", Short: "Sign in with a code sent to your email", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return runEmailLogin(cmd, args[0], resolver)
	}}
	login.Flags().Duration("timeout", 10*time.Minute, "Maximum time to wait for the emailed code")
	status := &cobra.Command{Use: "status [ADDRESS]", Short: "Check who is signed in", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		address := ""
		if len(args) > 0 {
			address = args[0]
		}
		return runAuthStatus(cmd, address, resolver)
	}}
	logout := &cobra.Command{Use: "logout [ADDRESS]", Short: "Sign out, keeping your ID", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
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
	list := &cobra.Command{Use: "list", Short: "List the people saved on this machine, and which one is in use", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return runAuthList(cmd)
	}}
	auth.AddCommand(list)
	choose := &cobra.Command{Use: "select [ADDRESS]", Short: "Choose which of the people signed in on this machine you are", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		founderHome, _ := cmd.Flags().GetString("founder-home")
		domain, _ := cmd.Flags().GetString("root-domain")
		var selection personlocal.Selection
		if len(args) == 1 {
			if cmd.Flags().Changed("founder-home") || cmd.Flags().Changed("root-domain") {
				return fmt.Errorf("supply ADDRESS or --founder-home with --root-domain, not both")
			}
			o, err := authOptions(cmd, args[0])
			if err != nil {
				return err
			}
			o.Resolver = resolver
			p, err := founderauth.OpenExisting(o)
			if err != nil {
				return err
			}
			defer p.Close()
			if err := p.Choose(cmd.Context()); err != nil {
				return err
			}
			selection = p.Selection()
		} else {
			if founderHome == "" || domain == "" {
				return fmt.Errorf("supply ADDRESS or both --founder-home and --root-domain to select existing custody")
			}
			for _, flag := range []string{"service", "registry", "auth-home"} {
				if cmd.Flags().Changed(flag) {
					return fmt.Errorf("--%s selects hosted custody; supply ADDRESS explicitly", flag)
				}
			}
			home, err := filepath.Abs(founderHome)
			if err != nil {
				return err
			}
			p, err := orgcreate.OpenFounderPerson(cmd.Context(), home, domain)
			if err != nil {
				return err
			}
			defer p.Close()
			selection = personlocal.Selection{Version: 1, Kind: "founder", ID: p.ID, Domain: p.Domain, Registry: p.Registry, Home: home}
		}
		if len(args) == 0 {
			if err := personlocal.Choose(selection); err != nil {
				return err
			}
		}
		asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
		if asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"status": "selected", "did_aw": selection.ID, "domain": selection.Domain})
		}
		if selection.ID == "" {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Selected: %s, who has no ID yet.\n", selection.Address)
			return err
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Selected person: %s in %s\n", selection.ID, selection.Domain)
		return err
	}}
	AddAuthFlags(choose)
	choose.Flags().String("founder-home", "", "The home of an organization you founded on this machine")
	choose.Flags().String("root-domain", "", "That organization's domain")
	auth.AddCommand(choose)
	return auth
}

// signInListing is one person saved on this machine, as aweb auth list
// --json gives it.
type signInListing struct {
	Address string `json:"address,omitempty"`
	Name    string `json:"name"`
	ID      string `json:"did_aw"`
	Domain  string `json:"domain"`
	Service string `json:"service,omitempty"`
	InUse   bool   `json:"in_use"`
}

// runAuthList names the people saved on this machine: every email sign-in
// kept here (founderauth.SignIns), signed out or not, since a sign-out keeps
// the person (Profile.Logout), and the selected person, which is marked in
// use. It ends with the command that switches to another one, or
// how to sign in when there is nobody (aweb-adyx.11.20, W12).
func runAuthList(cmd *cobra.Command) error {
	signIns, err := founderauth.SignIns()
	if err != nil {
		return err
	}
	selected, err := personlocal.SignedIn()
	if err != nil && !errors.Is(err, personlocal.ErrNoSelection) {
		return err
	}
	inUse := err == nil
	people := make([]personlocal.Selection, 0, len(signIns)+1)
	listed := false
	for _, s := range signIns {
		listed = listed || (inUse && s == selected)
		people = append(people, s)
	}
	if inUse && !listed {
		people = append([]personlocal.Selection{selected}, people...)
	}
	out := make([]signInListing, 0, len(people))
	for _, s := range people {
		out = append(out, signInListing{Address: s.Address, Name: s.Name(), ID: s.ID, Domain: s.Domain, Service: s.Origin, InUse: inUse && s == selected})
	}
	if asJSON, _ := cmd.Root().PersistentFlags().GetBool("json"); asJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"sign_ins": out})
	}
	w := cmd.OutOrStdout()
	if len(people) == 0 {
		_, err := fmt.Fprint(w, "Nobody has signed in on this machine yet.\nTo sign in with your email (EMAIL), run:\n\n  aweb auth login EMAIL\n")
		return err
	}
	fmt.Fprintln(w, "Saved on this machine:")
	// Two sign-ins with one email are told apart by their service.
	names := map[string]int{}
	for _, s := range people {
		names[s.Name()]++
	}
	var other *personlocal.Selection
	for i, s := range people {
		line := "  " + s.Name()
		if names[s.Name()] > 1 && s.Origin != "" {
			line += " at " + s.Origin
		}
		if out[i].InUse {
			line += " (in use)"
		} else if other == nil {
			other = &people[i]
		}
		fmt.Fprintln(w, line)
	}
	switch {
	case !inUse && other != nil:
		_, err = fmt.Fprintf(w, "None of them is in use. To use %s, run:\n\n  %s\n", other.Name(), other.SelectCommand())
	case other != nil:
		_, err = fmt.Fprintf(w, "To switch to %s, run:\n\n  %s\n", other.Name(), other.SelectCommand())
	}
	return err
}
