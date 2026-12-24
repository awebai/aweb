package main

// app human is aw's (cli/go/cmd/aw/app_human.go:1-349 at 4ee549559b): one of
// the session actions an app's manifest declares, run in a console session
// that a browser passkey login opens for a holding of the action's role.
// Its confirm completion, terminal-only output and protected terminal are
// aw's files of the same names, unchanged. What the new client changes is
// who asks:
//   - a standing home asks for itself or, when it is an agent certified
//     directly by a human, for that human (handoff-wire 1a), as in aw; its
//     own pinned manifest names the app;
//   - a person asks for themself with --human and --human-domain, or as the
//     one signed in on this machine, naming with --app-home the standing
//     home that installed the app, as for app credential register.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/handoff"
	"github.com/spf13/cobra"
)

// appHumanLifetime bounds one invocation: two handoffs (a first one and at
// most one renewal) and the sessions they open.
const appHumanLifetime = 45 * time.Minute

// terminalAttached reports whether a controlling terminal is attached.
var terminalAttached = awid.ControllingTerminalAttached

func newAppHumanCmd() *cobra.Command {
	var appHome, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "human <app> [<action>] [--<param> <value>...]",
		Short: "Run an action an app declares for its role holders, in a passkey session",
		Long: "Runs one of the session actions an app's manifest declares under owner_acts.session_actions,\n" +
			"in a console session that a browser passkey login opens for your holding of the action's role.\n" +
			"`aweb app human <app> --help` lists the declared actions. A protected field is typed at the\n" +
			"terminal with echo off and has no flag; a one-time output is written only to the terminal.\n" +
			"An agent's home asks for the human who certified it; a person names the home that installed\n" +
			"the app with --app-home.",
		DisableFlagParsing: true,
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		args, err := takeOwnFlags(cmd, args)
		if err != nil {
			return err
		}
		return runAppHuman(cmd, args, appHome, human, humanDomain)
	}
	cmd.Flags().StringVar(&appHome, "app-home", "", "As a person: the standing home that installed the app")
	addPersonFlags(cmd, &human, &humanDomain, "Run")
	return cmd
}

// takeOwnFlags sets aweb's own flags found in args, the root's and this
// command's, which flag parsing does not see for this command, and returns
// the rest: the app, the action and its parameters
// (cli/go/cmd/aw/app_human.go:44-88).
func takeOwnFlags(cmd *cobra.Command, args []string) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		flag := cmd.Flag(name)
		if !strings.HasPrefix(arg, "--") || flag == nil || isManifestHelpToken(arg) {
			rest = append(rest, arg)
			continue
		}
		if !hasValue {
			if flag.Value.Type() == "bool" {
				value = "true"
			} else {
				if i+1 >= len(args) {
					return nil, usage("missing value for --%s", name)
				}
				i++
				value = args[i]
			}
		}
		if err := flag.Value.Set(value); err != nil {
			return nil, usage("--%s: %v", name, err)
		}
		flag.Changed = true
	}
	return rest, nil
}

// sessionHolder is who asks for a session: a person for themself when one
// is named or --app-home is given, otherwise the selected standing home.
func sessionHolder(cmd *cobra.Command, appName, appHome, human, humanDomain string) (*holderParty, error) {
	if personRequested(cmd) || cmd.Flags().Changed("app-home") {
		p, err := selectedOrNamedPerson(cmd, human, humanDomain)
		if err != nil {
			return nil, err
		}
		return personHolder(cmd, p, appHome, appName)
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return nil, err
	}
	app, err := installedHolderApp(home, appName, reservedRootCommandNames(cmd.Root()))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), awid.APITimeout())
	defer cancel()
	client, signed, err := signedTeamClient(ctx, home, selectedTeam(cmd), nil)
	if err != nil {
		return nil, err
	}
	requester := signed.Identity.StableID
	principal, err := holderFor(requester, signed.Chain, appName)
	if err != nil {
		return nil, err
	}
	// The chain goes as X-AWID-ID-Chain when the holder is the parent.
	chainHeader := ""
	if principal != requester {
		if chainHeader, err = awid.EncodeIDChainHeader(signed.Chain); err != nil {
			return nil, err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Requesting as %s for the holder %s.\n", requester, principal)
	}
	sign := appOriginSigner(func(ctx context.Context, method string, target *url.URL, body []byte) (http.Header, error) {
		headers := http.Header{}
		headers.Set("Content-Type", "application/json")
		if chainHeader != "" {
			headers.Set("X-AWID-ID-Chain", chainHeader)
		}
		standing, err := awid.StandingClaims(ctx, ordinaryStandingSource(home, signed))
		if err != nil {
			return nil, err
		}
		if err := grantapps.SignResidentRequest(headers, method, target, signed, body, time.Now().UTC().Format(time.RFC3339), standing); err != nil {
			return nil, err
		}
		return headers, nil
	})
	return &holderParty{app: app, client: client, signed: signed, principal: principal, sign: sign, close: func() {}}, nil
}

// holderFor is the holder the identity requester starts sessions for
// (cli/go/cmd/aw/app_holder.go:143-167, 216-242): the human who certified it
// directly when its chain ends in an agent, and otherwise itself. An agent
// under anything else is told to run appName's action as the holder, the
// person path; aweb has no aw id create --human-parent to point to.
func holderFor(requester string, chain map[string]any, appName string) (string, error) {
	certificates, _ := chain["certificates"].([]any)
	fields := func(signed any) map[string]any {
		envelope, _ := signed.(map[string]any)
		certificate, _ := envelope["certificate"].(map[string]any)
		return certificate
	}
	if len(certificates) == 0 || fields(certificates[len(certificates)-1])["kind"] != "agent" {
		return requester, nil
	}
	missing := withErrorCode("requester_missing", fmt.Errorf("this identity is not an agent certified directly by a human, so it cannot start a session for one; run it as the holder yourself: aweb app human %s --app-home <the home that installed the app>, with --human and --human-domain or as the person signed in on this machine", appName))
	if len(certificates) < 2 {
		return "", missing
	}
	leaf, parent := fields(certificates[len(certificates)-1]), fields(certificates[len(certificates)-2])
	edge, _ := leaf["parent"].(map[string]any)
	holder, _ := edge["id"].(string)
	if edge["kind"] != "identity" || parent["kind"] != "human" || holder == "" || parent["id"] != holder {
		return "", missing
	}
	return holder, nil
}

func runAppHuman(cmd *cobra.Command, args []string, appHome, human, humanDomain string) error {
	if len(args) == 0 || isManifestHelpToken(args[0]) {
		return cmd.Help()
	}
	holder, err := sessionHolder(cmd, args[0], appHome, human, humanDomain)
	if err != nil {
		return err
	}
	defer holder.close()
	app := holder.app
	actions := app.Resolved.OwnerActs.SessionActions
	if len(args) == 1 || isManifestHelpToken(args[1]) {
		fmt.Fprint(cmd.OutOrStdout(), formatSessionActions(app.Name, actions))
		return nil
	}
	action, err := sessionAction(actions, args[1])
	if err != nil {
		return err
	}
	params, rawBody, err := parseManifestDispatchArgs(args[2:])
	if err != nil {
		return err
	}
	if rawBody != nil {
		var body map[string]any
		if err := json.Unmarshal(rawBody, &body); err != nil {
			return usage("--body-file must hold a JSON object: %v", err)
		}
		for name, value := range body {
			if _, ok := params[name]; !ok {
				params[name] = value
			}
		}
	}
	if _, ok := params["installation_id"]; ok {
		return withErrorCode("installation_id_not_a_flag", fmt.Errorf("installation_id is filled by aweb from the installed app; it has no flag"))
	}
	protected := protectedParams(action)
	for _, name := range protected {
		if _, ok := params[name]; ok {
			return withErrorCode("protected_input_unavailable", fmt.Errorf("%s is protected: it is typed at the terminal and has no flag", name))
		}
	}
	if len(protected) > 0 {
		if err := protectedTerminal("protected_input_unavailable", terminalAttached); err != nil {
			return err
		}
	}
	if len(action.TerminalOutput) > 0 {
		if err := protectedTerminal("protected_output_unavailable", terminalAttached); err != nil {
			return err
		}
	}
	opts, err := holder.options(cmd, action.Role)
	if err != nil {
		return err
	}
	params["installation_id"] = opts.Scope.InstallationID
	var secrets [][]byte
	defer func() {
		for _, value := range secrets {
			clear(value)
		}
	}()
	for _, name := range protected {
		value, err := awid.TerminalPassphrasePrompt()(fmt.Sprintf("%s (typed, not shown): ", name))
		if err != nil {
			return withErrorCode("protected_input_unavailable", err)
		}
		secrets = append(secrets, value)
		params[name] = string(value)
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), appHumanLifetime)
	defer cancel()
	runner := &sessionRunner{opts: opts}
	if err := runner.open(ctx); err != nil {
		return sessionError(err)
	}
	if action.Kind == appmanifest.SessionActionConfirm {
		return sessionError(runConfirmAction(ctx, cmd, runner, actions, action, params))
	}
	request, err := action.Request(params)
	if err != nil {
		return err
	}
	resp, err := runner.do(ctx, request)
	if err != nil {
		return sessionError(err)
	}
	return printActionResponse(cmd, resp, nil)
}

// sessionError keeps a handoff's refusal code under --json.
func sessionError(err error) error {
	var refusal *handoff.Error
	if errors.As(err, &refusal) {
		return withErrorCode(refusal.Code, err)
	}
	return err
}

// sessionRunner holds the invocation's one live session and its one renewal.
type sessionRunner struct {
	opts    handoff.Options
	session *handoff.Session
	renewed bool
}

func (r *sessionRunner) open(ctx context.Context) error {
	session, err := handoff.OpenSession(ctx, r.opts)
	if err != nil {
		return err
	}
	r.session = session
	return nil
}

func (r *sessionRunner) renew(ctx context.Context) error {
	if r.renewed {
		return withErrorCode("console_session_required", errors.New("the app refused the renewed session too"))
	}
	r.renewed = true
	return r.open(ctx)
}

func (r *sessionRunner) send(ctx context.Context, request *appmanifest.SessionRequest) (*handoff.Response, error) {
	return r.session.Do(ctx, request.Method, request.PathQuery, request.Body)
}

// do sends a read, stage or draft request, renewing the session once when
// the app refuses it. A refused session request had no effect, so it is
// sent again in the renewed session.
func (r *sessionRunner) do(ctx context.Context, request *appmanifest.SessionRequest) (*handoff.Response, error) {
	for {
		resp, err := r.send(ctx, request)
		if err != nil {
			return nil, err
		}
		switch sessionRefusal(resp) {
		case "":
			return resp, nil
		case "console_session_required":
			if err := r.renew(ctx); err != nil {
				return nil, err
			}
		case "role_not_held":
			return nil, roleNotHeld(false)
		default:
			return nil, appRefusal(resp)
		}
	}
}

func runConfirmAction(ctx context.Context, cmd *cobra.Command, runner *sessionRunner, actions []appmanifest.SessionAction, action appmanifest.SessionAction, params map[string]any) error {
	readAction, err := sessionAction(actions, action.Completion.Read)
	if err != nil {
		return err
	}
	readRequest, err := readAction.Request(params)
	if err != nil {
		return err
	}
	confirmRequest, err := action.Request(params)
	if err != nil {
		return err
	}
	outcome, err := runConfirm(ctx, confirmSteps{
		Completion: *action.Completion,
		Read:       func(ctx context.Context) (*handoff.Response, error) { return runner.send(ctx, readRequest) },
		Confirm:    func(ctx context.Context) (*handoff.Response, error) { return runner.send(ctx, confirmRequest) },
		Renew:      runner.renew,
		Sleep:      time.Sleep,
	})
	if err != nil {
		return err
	}
	if outcome.Code == "confirm_already_applied" {
		fmt.Fprintln(cmd.ErrOrStderr(), "confirm_already_applied: the change was already applied; aweb did not confirm it again.")
		return nil
	}
	return printActionResponse(cmd, outcome.Response, action.TerminalOutput)
}

// printActionResponse writes the members terminal_output names only to the
// controlling terminal and prints the rest.
func printActionResponse(cmd *cobra.Command, resp *handoff.Response, terminalOutput []string) error {
	var body any
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		if len(terminalOutput) > 0 {
			return fmt.Errorf("the app's answer is not JSON, so its terminal-only members cannot be separated")
		}
		_, err := cmd.OutOrStdout().Write(resp.Body)
		return err
	}
	if len(terminalOutput) > 0 {
		taken, rest := takeTerminalOutput(body, terminalOutput)
		if err := writeToTerminal(taken); err != nil {
			return err
		}
		body = rest
	}
	data, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), string(data))
	return err
}

// writeToTerminal writes each value to the controlling terminal, labelled
// with its pointer. It is never logged or traced.
func writeToTerminal(values []terminalValue) error {
	if len(values) == 0 {
		return nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return withErrorCode("protected_output_unavailable", fmt.Errorf("open the controlling terminal: %w", err))
	}
	defer tty.Close()
	for _, v := range values {
		text, ok := v.Value.(string)
		if !ok {
			data, _ := json.Marshal(v.Value)
			text = string(data)
		}
		if _, err := io.WriteString(tty, v.Pointer+": "+text+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func sessionAction(actions []appmanifest.SessionAction, name string) (appmanifest.SessionAction, error) {
	for _, a := range actions {
		if strings.TrimSpace(a.Name) == strings.TrimSpace(name) {
			return a, nil
		}
	}
	return appmanifest.SessionAction{}, withErrorCode("session_action_unknown", fmt.Errorf("the app declares no session action %q", strings.TrimSpace(name)))
}

func protectedParams(action appmanifest.SessionAction) []string {
	var names []string
	for _, p := range action.Params {
		if p.Protected != nil && *p.Protected {
			names = append(names, strings.TrimSpace(p.Name))
		}
	}
	return names
}

func formatSessionActions(appName string, actions []appmanifest.SessionAction) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Session actions of %s (aweb app human %s <action> ...):\n", appName, appName)
	sorted := append([]appmanifest.SessionAction(nil), actions...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, a := range sorted {
		fmt.Fprintf(&b, "  %-24s %-8s %s\n", a.Name, a.Kind, a.Description)
	}
	return b.String()
}
