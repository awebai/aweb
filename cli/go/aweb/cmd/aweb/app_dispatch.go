package main

// Installed app dispatch: `aweb <app> <verb> [flags]` runs an agent tool of an
// app installed in the selected standing home. It is aw's manifest dispatch
// (cli/go/cmd/aw/plugin.go:1042-1570 and id_request.go:204-297,371-403 at
// 9e7304c45), with these move changes:
//   - the global flags it skips and reads are aweb's (--json, --identity-home,
//     --team), not aw's (--human, --human-domain, --server-name, --debug,
//     --trace): aweb has no human participation and no trace flag;
//   - the manifest is the home's plugins/<app>/manifest.json (app_store.go),
//     not the per-machine plugin directory, and reserved names are aweb's own
//     root commands (reservedRootCommandNames);
//   - a signed tool is signed by the home's resident (standinghome
//     LoadSignedMember: key, certificate, selected team, did:aw), not aw's
//     selected identity;
//   - a grant seat holds no manifests, so it reads none: it sends the app,
//     verb and arguments to its resident's custody, which signs from the
//     grant's snapshot (aw's executeGrantManifestTool, plugin.go:1404-1465),
//     and it has no help and no unsigned tools;
//   - executable plugins are not carried (aweb-cli.md section 2.4), nor is
//     Library's local-file materialize step: ordinary Library tools dispatch
//     like any other.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// maxResponseBytes bounds the HTTP response of the services the identity
// exchanges call (enrolment, invitations, human links), as aw's does
// (cli/go/cmd/aw/plugin.go:949).
var maxResponseBytes int64 = 10 << 20

// A tool call's request body, from --body-file or stdin, and a tool's HTTP
// response are each bounded at 64 MiB, so that an agent can post and read
// what a person can through the app: a reply with a photo is about 11.7 MiB
// as base64, an article about 43.7 MiB. The bound is the client's, not the
// manifest's; a larger single body waits for the large-file contract
// (aweb-aeke). Mail reply keeps maxBodyFileBytes.
const (
	maxToolRequestBytes  int64 = 64 << 20
	maxToolResponseBytes int64 = 64 << 20
)

type installedManifestToolResult struct {
	Status int
	Body   []byte
}

type manifestToolParamInfo struct {
	Name        string
	Location    string
	Type        string
	Description string
	Required    bool
}

// dispatchGlobals are the root flags given before the app name.
type dispatchGlobals struct {
	identityHome *string
	team         string
	json         bool
}

// dispatchInstalledApp runs args as an installed app's command when its first
// non-flag argument names one in the selected home and no root command. It
// reports whether it dispatched, the exit code, and an error for the caller to
// report as any command error. aw's dispatchPluginIfRequested and
// dispatchInstalledManifestPlugin (plugin.go:1042-1111, 1297-1314).
func dispatchInstalledApp(root *cobra.Command, args []string, stdout io.Writer) (int, bool, error) {
	commandName, commandIndex := firstNonFlagArg(args)
	if commandName == "" || commandIndex < 0 {
		return 0, false, nil
	}
	reserved := reservedRootCommandNames(root)
	if reserved[commandName] {
		return 0, false, nil
	}
	if err := validAppName(commandName); err != nil {
		return 0, false, nil
	}
	globals, err := parseDispatchGlobals(args[:commandIndex])
	if err != nil {
		return 0, false, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return 1, true, err
	}
	home, err := standinghome.Resolve(wd, globals.identityHome)
	if err != nil {
		return 0, false, nil
	}
	var result *installedManifestToolResult
	switch home.State {
	case standinghome.StateGrantSeat:
		result, err = executeGrantSeatApp(home, globals.team, reserved, commandName, args[commandIndex+1:])
	case standinghome.StateStanding:
		var exists bool
		result, exists, err = executeInstalledApp(home, globals.team, reserved, commandName, args[commandIndex+1:])
		if !exists {
			return 0, false, nil
		}
	default:
		return 0, false, nil
	}
	if err != nil {
		return 1, true, err
	}
	if _, err := stdout.Write(result.Body); err != nil {
		return 1, true, err
	}
	if result.Status >= 400 {
		return 1, true, nil
	}
	return 0, true, nil
}

// firstNonFlagArg is aw's (plugin.go:1123-1151) over aweb's root flags.
func firstNonFlagArg(args []string) (string, int) {
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1], i + 1
			}
			return "", -1
		}
		if strings.HasPrefix(arg, "--identity-home=") || strings.HasPrefix(arg, "--team=") || strings.HasPrefix(arg, "--json=") {
			continue
		}
		switch arg {
		case "--json":
			continue
		case "--identity-home", "--team":
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			return "", -1
		}
		return arg, i
	}
	return "", -1
}

// parseDispatchGlobals reads the root flags firstNonFlagArg skipped, as cobra
// would: Cobra does not run for installed apps (aw plugin.go:1088-1097).
func parseDispatchGlobals(args []string) (dispatchGlobals, error) {
	var out dispatchGlobals
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		switch name {
		case "json":
			if hasValue {
				parsed, err := strconv.ParseBool(value)
				if err != nil {
					return dispatchGlobals{}, usage("invalid boolean for --json: %q", value)
				}
				out.json = parsed
			} else {
				out.json = true
			}
		case "identity-home", "team":
			if !hasValue {
				if i+1 >= len(args) {
					return dispatchGlobals{}, usage("missing value for --%s", name)
				}
				i++
				value = args[i]
			}
			if name == "team" {
				out.team = strings.TrimSpace(value)
			} else {
				home := value
				out.identityHome = &home
			}
		}
	}
	return out, nil
}

func installedManifestTool(manifest appmanifest.Manifest, verb string) (*appmanifest.Tool, error) {
	for i := range manifest.Tools {
		if strings.TrimSpace(manifest.Tools[i].Name) == strings.TrimSpace(verb) {
			return &manifest.Tools[i], nil
		}
	}
	return nil, fmt.Errorf("tool %q not found", verb)
}

func manifestToolParamInfos(tool *appmanifest.Tool) []manifestToolParamInfo {
	if tool == nil {
		return nil
	}
	required := map[string]bool{}
	switch values := tool.InputSchema["required"].(type) {
	case []any:
		for _, value := range values {
			required[fmt.Sprint(value)] = true
		}
	case []string:
		for _, value := range values {
			required[value] = true
		}
	}
	properties, _ := tool.InputSchema["properties"].(map[string]any)
	infos := make([]manifestToolParamInfo, 0, len(tool.Params))
	for _, param := range tool.Params {
		name := strings.TrimSpace(param.Name)
		info := manifestToolParamInfo{Name: name, Location: strings.TrimSpace(param.In), Type: "string", Required: required[name]}
		if property, ok := properties[name].(map[string]any); ok {
			if value := strings.TrimSpace(fmt.Sprint(property["type"])); value != "" && value != "<nil>" {
				info.Type = value
			}
			info.Description = strings.TrimSpace(fmt.Sprint(property["description"]))
			if info.Description == "<nil>" {
				info.Description = ""
			}
		}
		infos = append(infos, info)
	}
	return infos
}

func renderInstalledManifestAppHelp(name string, resolved *appmanifest.Resolved) []byte {
	var out strings.Builder
	fmt.Fprintf(&out, "Usage:\n  aweb %s <verb> [flags]\n  aweb %s help [verb]\n\nAvailable verbs:\n", name, name)
	for _, verb := range resolved.AgentTools {
		tool, _ := resolved.Tool(verb)
		fmt.Fprintf(&out, "  %-20s %s\n", verb, strings.TrimSpace(tool.Description))
	}
	return []byte(out.String())
}

// installedAgentTool returns a declared tool an agent caller may invoke: the
// CLI is an agent caller, so surface-only and hook-only tools are refused.
func installedAgentTool(resolved *appmanifest.Resolved, verb string) (*appmanifest.Tool, error) {
	tool, err := installedManifestTool(resolved.Manifest, verb)
	if err != nil {
		return nil, err
	}
	if err := resolved.CheckAgentTool(verb); err != nil {
		return nil, manifestError(err)
	}
	return tool, nil
}

func renderInstalledManifestVerbHelp(name string, tool *appmanifest.Tool) []byte {
	var out strings.Builder
	fmt.Fprintf(&out, "Usage:\n  aweb %s %s [flags]\n", name, strings.TrimSpace(tool.Name))
	if description := strings.TrimSpace(tool.Description); description != "" {
		fmt.Fprintf(&out, "\n%s\n", description)
	}
	infos := manifestToolParamInfos(tool)
	if len(infos) > 0 {
		out.WriteString("\nFlags:\n")
		for _, info := range infos {
			qualifiers := []string{info.Location}
			if info.Required {
				qualifiers = append(qualifiers, "required")
			}
			fmt.Fprintf(&out, "  --%s <%s>  %s", info.Name, info.Type, strings.Join(qualifiers, ", "))
			if info.Description != "" {
				fmt.Fprintf(&out, ". %s", info.Description)
			}
			out.WriteByte('\n')
		}
	}
	mode := strings.TrimSpace(tool.Body.Mode)
	if mode == "" {
		mode = "json"
	}
	out.WriteString("\nBody:\n")
	if mode == "raw" {
		fmt.Fprintf(&out, "  --body-file <path> supplies the raw body (%s); raw parameter: --%s.\n", strings.TrimSpace(tool.Body.ContentType), strings.TrimSpace(tool.Body.RawParam))
	} else {
		out.WriteString("  --body-file <path> supplies a JSON object; explicit body flags merge over matching file values.\n")
	}
	return []byte(out.String())
}

func validateManifestDispatchArgs(name string, tool *appmanifest.Tool, args map[string]any) error {
	known := map[string]bool{}
	valid := make([]string, 0, len(tool.Params)+1)
	for _, info := range manifestToolParamInfos(tool) {
		known[info.Name] = true
		valid = append(valid, "--"+info.Name)
	}
	valid = append(valid, "--body-file")
	sort.Strings(valid)
	var unknown []string
	for arg := range args {
		if !known[arg] {
			unknown = append(unknown, "--"+arg)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return usage("unknown flag %s for %s %s; valid flags: %s", strings.Join(unknown, ", "), name, strings.TrimSpace(tool.Name), strings.Join(valid, ", "))
}

func isManifestHelpToken(value string) bool {
	switch strings.TrimSpace(value) {
	case "--help", "-h", "help":
		return true
	default:
		return false
	}
}

// prepareManifestCall is what args ask of the app name by its manifest: its
// help, or the request of one of its agent tools that allowed takes.
func prepareManifestCall(resolved *appmanifest.Resolved, reserved map[string]bool, name string, args []string, allowed func(*appmanifest.Tool) error) (*installedManifestToolResult, *appmanifest.InterpretedRequest, error) {
	for len(args) > 0 && (args[0] == "--json" || strings.HasPrefix(args[0], "--json=")) {
		if _, _, err := parseManifestDispatchArgs(args[:1]); err != nil {
			return nil, nil, err
		}
		args = args[1:]
	}
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return nil, nil, fmt.Errorf("missing verb for app %q; run `aweb %s --help`", name, name)
	}
	if isManifestHelpToken(args[0]) {
		if strings.TrimSpace(args[0]) == "help" && len(args) == 2 {
			tool, err := installedAgentTool(resolved, args[1])
			if err != nil {
				return nil, nil, err
			}
			return &installedManifestToolResult{Status: http.StatusOK, Body: renderInstalledManifestVerbHelp(name, tool)}, nil, nil
		}
		if len(args) != 1 {
			return nil, nil, usage("help accepts at most one verb")
		}
		return &installedManifestToolResult{Status: http.StatusOK, Body: renderInstalledManifestAppHelp(name, resolved)}, nil, nil
	}
	verb := strings.TrimSpace(args[0])
	tool, err := installedAgentTool(resolved, verb)
	if err != nil {
		return nil, nil, err
	}
	if len(args) == 2 && isManifestHelpToken(args[1]) {
		return &installedManifestToolResult{Status: http.StatusOK, Body: renderInstalledManifestVerbHelp(name, tool)}, nil, nil
	}
	if err := allowed(tool); err != nil {
		return nil, nil, err
	}
	parsedArgs, rawBody, err := parseManifestDispatchArgs(args[1:])
	if err != nil {
		return nil, nil, err
	}
	if err := validateManifestDispatchArgs(name, tool, parsedArgs); err != nil {
		return nil, nil, err
	}
	spec, err := appmanifest.Interpret(appmanifest.InterpretRequest{
		Manifest:      resolved.Manifest,
		Verb:          verb,
		Args:          parsedArgs,
		RawBody:       rawBody,
		ReservedNames: reserved,
	})
	return nil, spec, err
}

// executeInstalledApp is aw's executeInstalledManifestTool (plugin.go:1316-1434)
// over the app that appSourceFor finds, signed by the home's resident.
func executeInstalledApp(home standinghome.Home, team string, reserved map[string]bool, name string, args []string) (*installedManifestToolResult, bool, error) {
	source, err := appSourceFor(context.Background(), home, team, reserved, name)
	if err != nil {
		return nil, true, err
	}
	if source == nil {
		return nil, false, nil
	}
	help, spec, err := prepareManifestCall(source.resolved, reserved, name, args, func(tool *appmanifest.Tool) error {
		if source.identity == nil {
			return nil
		}
		return refuseTeamToolOfIdentityInstall(name, tool)
	})
	if err != nil || help != nil {
		return help, true, err
	}
	parsedURL, err := url.Parse(spec.URL)
	if err != nil {
		return nil, true, err
	}
	headers := make(http.Header)
	for key, value := range spec.Headers {
		headers.Set(key, value)
	}
	if spec.Auth == "none" {
		result, err := executeUnsignedManifestRequest(spec.Method, parsedURL, spec.Body, headers)
		if err != nil {
			return nil, true, err
		}
		return result, true, nil
	}
	if spec.Auth == "identity" {
		// An identity tool carries the home's identity and nothing else: no
		// team certificate, grant, ID chain or standing (aweb-aeiz item 4).
		identity, err := standinghome.LoadSignedIdentity(home)
		if err != nil {
			return nil, true, err
		}
		if err := signIdentityRequestHeaders(headers, spec.Method, parsedURL, identity, spec.Body, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return nil, true, err
		}
		result, err := executeUnsignedManifestRequest(spec.Method, parsedURL, spec.Body, headers)
		if err != nil {
			return nil, true, err
		}
		return result, true, nil
	}
	// A team with no coordination server signs app calls too: its
	// membership is read without a service (LoadSignedMember).
	signed, err := standinghome.LoadSignedMember(home, team)
	if err != nil {
		return nil, true, err
	}
	// An installed app's tool call is an ordinary team request: it carries the
	// resident's standing as the team client's requests do.
	standing, err := awid.StandingClaims(context.Background(), ordinaryStandingSource(home, signed))
	if err != nil {
		return nil, true, err
	}
	if err := grantapps.SignResidentRequest(headers, spec.Method, parsedURL, signed, spec.Body, time.Now().UTC().Format(time.RFC3339), standing); err != nil {
		return nil, true, err
	}
	result, err := executeUnsignedManifestRequest(spec.Method, parsedURL, spec.Body, headers)
	if err != nil {
		return nil, true, err
	}
	return result, true, nil
}

// executeGrantSeatApp is aw's executeGrantManifestTool (plugin.go:1404-1465)
// for a grant seat. The seat has no authority over an app: custody re-interprets the call
// against the grant's mint-time snapshot of the tool and returns the exact
// signed request, which is sent as it is, never to a redirect target.
func executeGrantSeatApp(home standinghome.Home, team string, reserved map[string]bool, name string, args []string) (*installedManifestToolResult, error) {
	if result, done, err := executeSeatManifest(home, reserved, name, args); done {
		return result, err
	}
	for len(args) > 0 && (args[0] == "--json" || strings.HasPrefix(args[0], "--json=")) {
		if _, _, err := parseManifestDispatchArgs(args[:1]); err != nil {
			return nil, err
		}
		args = args[1:]
	}
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return nil, fmt.Errorf("missing verb for app %q", name)
	}
	if isManifestHelpToken(args[0]) || (len(args) == 2 && isManifestHelpToken(args[1])) {
		return nil, usage("app help is read from the resident's standing home; a grant seat holds no manifests")
	}
	verb := strings.TrimSpace(args[0])
	parsedArgs, rawBody, err := parseManifestDispatchArgs(args[1:])
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), awid.APITimeout())
	defer cancel()
	client, _, err := grantSeatClient(ctx, home, team)
	if err != nil {
		return nil, err
	}
	signed, err := client.SignAppRequestViaCustody(ctx, name, verb, parsedArgs, rawBody)
	if err != nil {
		if errors.Is(err, awid.ErrAppToolDenied) {
			return nil, withErrorCode(string(awid.CustodyRefusalAppToolDenied), fmt.Errorf("%w: %s %s is not delegated to this grant; installing an app does not update an existing grant's tool snapshot. Ask the resident to approve the app and mint a replacement grant, then restart this session using the new grant (see aweb id grant mint --help)", err, name, verb))
		}
		var refusal *awid.CustodyError
		if errors.As(err, &refusal) {
			return nil, withErrorCode(refusal.Code, err)
		}
		return nil, err
	}
	target, err := url.Parse(signed.URL)
	if err != nil {
		return nil, err
	}
	body, err := base64.StdEncoding.DecodeString(signed.Body)
	if err != nil {
		return nil, err
	}
	headers := make(http.Header)
	for key, value := range signed.Headers {
		headers.Set(key, value)
	}
	return executeUnsignedManifestRequest(signed.Method, target, body, headers)
}

// signIdentityRequestHeaders signs an identity tool's request with the
// identity-only team-auth v2 envelope (team-auth-envelope-v2.md,
// Identity-only requests), as the aweb client signs a request it makes with
// no team certificate (awid Client.signRequest): the did_aw claim in place of
// team_id, the identity's did:aw or "" for a local identity, and
// X-AWEB-DID-AW only for a did:aw. No other credential is attached.
func signIdentityRequestHeaders(headers http.Header, method string, parsedURL *url.URL, signed standinghome.SignedIdentity, bodyBytes []byte, timestamp string) error {
	if len(signed.SigningKey) != ed25519.PrivateKeySize || signed.Identity == nil {
		return fmt.Errorf("the resident's signing identity is required")
	}
	didAW := strings.TrimSpace(signed.Identity.StableID)
	didKey, signature, canonical, err := awid.SignRequestCredential(signed.SigningKey, method, parsedURL, "did_aw", didAW, timestamp, bodyBytes, nil)
	if err != nil {
		return err
	}
	headers.Set("Authorization", fmt.Sprintf("DIDKey %s %s", didKey, signature))
	headers.Set("X-AWEB-Timestamp", timestamp)
	headers.Set("X-AWEB-Signed-Payload", base64.RawURLEncoding.EncodeToString([]byte(canonical)))
	if didAW != "" {
		headers.Set("X-AWEB-DID-AW", didAW)
	}
	if len(bodyBytes) > 0 && strings.TrimSpace(headers.Get("Content-Type")) == "" {
		headers.Set("Content-Type", "application/json")
	}
	return nil
}

// executeUnsignedManifestRequest is aw's (plugin.go:1467-1496): a request
// never replayed to a redirect target, with its response bounded.
func executeUnsignedManifestRequest(method string, parsedURL *url.URL, bodyBytes []byte, headers http.Header) (*installedManifestToolResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), awid.APITimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, parsedURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header = headers.Clone()
	awid.TraceHTTPRequest(req, bodyBytes)
	client := &http.Client{
		Timeout:   awid.APITimeout(),
		Transport: awid.NewAPITransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := awid.TraceHTTPResponse(resp); err != nil {
		return nil, err
	}
	responseBody, err := readAllBounded(resp.Body, maxToolResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read manifest tool response: %w", err)
	}
	return &installedManifestToolResult{Status: resp.StatusCode, Body: responseBody}, nil
}

func parseManifestDispatchArgs(args []string) (map[string]any, []byte, error) {
	out := map[string]any{}
	var rawBody []byte
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return nil, nil, usage("unexpected positional argument %q", arg)
		}
		nameValue := strings.TrimPrefix(arg, "--")
		name, value, hasValue := strings.Cut(nameValue, "=")
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, nil, usage("empty flag name")
		}
		// Manifest tools already return the app's response body. Consume the
		// global boolean flag, never forward it as an app argument.
		if name == "json" {
			if hasValue {
				if _, err := strconv.ParseBool(value); err != nil {
					return nil, nil, usage("invalid boolean for --json: %q", value)
				}
			}
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, nil, usage("missing value for --%s", name)
			}
			i++
			value = args[i]
		}
		if name == "body-file" {
			data, err := readManifestBodyFile(value)
			if err != nil {
				return nil, nil, err
			}
			rawBody = data
			continue
		}
		addManifestArgValue(out, name, value)
	}
	return out, rawBody, nil
}

func readManifestBodyFile(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, usage("--body-file requires a path or -")
	}
	if path == "-" {
		return readAllBounded(os.Stdin, maxToolRequestBytes)
	}
	return readFileBounded(path, maxToolRequestBytes)
}

func addManifestArgValue(out map[string]any, name, value string) {
	if existing, ok := out[name]; ok {
		switch v := existing.(type) {
		case []any:
			out[name] = append(v, value)
		default:
			out[name] = []any{v, value}
		}
		return
	}
	out[name] = value
}

// executeSeatManifest answers what needs no authority from the copy of the
// app's manifest that a permanent run has beside its seat: help, a mistake in the
// call, and a tool that nobody signs. It is done when there is an answer; a
// team tool is custody's, by its own snapshot and never by this copy.
func executeSeatManifest(home standinghome.Home, reserved map[string]bool, name string, args []string) (*installedManifestToolResult, bool, error) {
	data, err := readFileBounded(manifestPluginManifestPath(seatAppsRoot(home.Root), name), maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	resolved, err := appmanifest.Load(data, reserved)
	if err != nil {
		return nil, true, fmt.Errorf("the manifest of %s in this run: %w", name, manifestError(err))
	}
	help, spec, err := prepareManifestCall(resolved, reserved, name, args, func(tool *appmanifest.Tool) error {
		if strings.TrimSpace(tool.Auth) == "identity" {
			return refuse(string(awid.CustodyRefusalAppToolDenied), "%s %s signs with the agent's own identity, and a permanent agent's run cannot use such a tool", name, strings.TrimSpace(tool.Name))
		}
		return nil
	})
	if err != nil || help != nil {
		return help, true, err
	}
	if spec.Auth != "none" {
		return nil, false, nil
	}
	target, err := url.Parse(spec.URL)
	if err != nil {
		return nil, true, err
	}
	headers := make(http.Header)
	for key, value := range spec.Headers {
		headers.Set(key, value)
	}
	result, err := executeUnsignedManifestRequest(spec.Method, target, spec.Body, headers)
	return result, true, err
}
