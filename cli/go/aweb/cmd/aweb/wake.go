package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
)

// The standing edition's wake surface: aw's spellings, argument arrays and
// registration document, on the clean client's own store and standing
// identity homes (docs/vectors/standing-wake-delta-v1.json; B9 §2.7).

const (
	codeIdentityHomeNotStanding = "identity_home_not_standing"
	codeWakeBindingUnverified   = "wake_binding_unverified"
	// codeRegistrationUnsupported refuses a registration member this
	// edition does not admit.
	codeRegistrationUnsupported = "wake_registration_unsupported"
	// wakeRestartCommand starts this client's broker; it is named when a
	// wedged daemon has to be restarted.
	wakeRestartCommand = "aweb wake run"
)

// refusal is a typed failure. Under --json it is one error envelope on
// stdout; human calls print its actionable message on stderr.
type refusal struct {
	code    string
	message string
	exit    int
	// release, when set, is the release a refused or unconfirmed release
	// command reports beside its error (the standing contract's
	// retire_member_refused and grant_revoke_failed): a *retireRelease or a
	// *grantRelease.
	release any
	// outcome, when set, is the result of a mail sent under a chosen message
	// ID that is not a mail (mail_message_id.go): --json prints its fields
	// beside the error.
	outcome *sendOutcome
	// fields, when set, are more of what a refusal says, which --json prints
	// beside the error: the open children or points of a refused resolve
	// (mail_resolve_open.go).
	fields map[string]any
	// notAdmitted, when set, is the code of why a team's service did not
	// admit the seat whose accept is refused (id_team_accept_effect.go).
	notAdmitted string
}

func (r *refusal) Error() string { return r.message }

func refuse(code, format string, args ...any) *refusal {
	return &refusal{code: code, message: fmt.Sprintf(format, args...), exit: 2}
}

func usage(format string, args ...any) *refusal {
	return refuse("error", format, args...)
}

func writeEnvelope(w io.Writer, code, message string) error {
	return json.NewEncoder(w).Encode(map[string]map[string]string{
		"error": {"code": code, "message": message},
	})
}

// writeRefusal writes r's envelope, with its release beside the error when
// it has one.
func writeRefusal(w io.Writer, r *refusal) error {
	if r.outcome != nil {
		return json.NewEncoder(w).Encode(struct {
			*sendOutcome
			Error map[string]string `json:"error"`
		}{r.outcome, map[string]string{"code": r.code, "message": r.message}})
	}
	if r.fields != nil {
		answer := map[string]any{"error": map[string]string{"code": r.code, "message": r.message}}
		for key, value := range r.fields {
			answer[key] = value
		}
		return json.NewEncoder(w).Encode(answer)
	}
	if r.release == nil {
		return writeEnvelope(w, r.code, r.message)
	}
	return json.NewEncoder(w).Encode(map[string]any{
		"error":   map[string]string{"code": r.code, "message": r.message},
		"release": r.release,
	})
}

// retainedResult is a command whose result was already printed and that
// still exits nonzero: a retirement retained as pending or unknown.
type retainedResult struct {
	exit    int
	message string
}

func (r *retainedResult) Error() string { return r.message }

// runGrant is the grant by which a permanent agent's run receives, when root
// is one; ok is false for any other home. A grant that reads for a person is
// refused: only an agent is woken.
func runGrant(root string) (seat standinghome.GrantSeat, ok bool, err error) {
	home, err := standinghome.Resolve("", &root)
	if err != nil || home.State != standinghome.StateGrantSeat {
		return seat, false, err
	}
	if seat, err = standinghome.LoadGrantSeat(home, ""); err == nil && seatOfPerson(seat) {
		err = fmt.Errorf("the grant in %s reads for a person; only an agent is woken", root)
	}
	return seat, true, err
}

// resolveStandingIdentityHome runs the standing resolver on a field's
// unmodified value, before any normalization, and requires a standing home, or
// the grant of a permanent agent's run.
func resolveStandingIdentityHome(field, raw string) error {
	if strings.TrimSpace(raw) != raw {
		return usage("%s %q has leading or trailing space", field, raw)
	}
	value := raw
	home, err := standinghome.Resolve("", &value)
	if err != nil {
		var notStanding *standinghome.NotStandingError
		if errors.As(err, &notStanding) {
			return refuse(codeIdentityHomeNotStanding, "%s: %v", field, err)
		}
		return usage("%s: %v", field, err)
	}
	if home.State != standinghome.StateStanding && home.State != standinghome.StateGrantSeat {
		return refuse(codeIdentityHomeNotStanding, "%s: %s is not a standing identity home", field, raw)
	}
	return nil
}

// verifyIdentityRecords refuses a registration naming an identity home whose
// completed identity, aw's identity.yaml read the way aw reads it, cannot be
// loaded: a marker alone is also the state of an unfinished create, so
// nothing backs a binding of that home. A run's grant holds no identity of its
// own: the grant has to load.
func verifyIdentityRecords(reg wake.Registration) error {
	fields := [][2]string{{"identity_home", reg.IdentityHome}, {"primary_identity_home", reg.PrimaryIdentityHome}}
	for index, binding := range reg.ReceiveIdentities {
		fields = append(fields, [2]string{fmt.Sprintf("receive_identities[%d].identity_home", index), binding.IdentityHome})
	}
	for _, field := range fields {
		if field[1] == "" {
			continue
		}
		_, isGrant, err := runGrant(field[1])
		if !isGrant {
			_, err = awconfig.LoadWorktreeIdentityFrom(filepath.Join(field[1], "identity.yaml"))
		}
		if err != nil {
			return refuse(codeWakeBindingUnverified, "%s %s has no completed identity: %v", field[0], field[1], err)
		}
	}
	return nil
}

// verifyBindingTeams confirms each binding's team, claimed or taken from the
// home's teams.yaml by the released normalization, with aw's own
// team-certificate check: the home's teams.yaml holds a membership for that
// team, and the certificate that membership names (cert_path, read through
// aw's link-safe stored-path guard, as awconfig's selection reads it) loads
// for that exact team. reg is already normalized, so the binding checked is
// the binding that is sent and stored.
func verifyBindingTeams(reg wake.Registration) error {
	for index, binding := range reg.ReceiveIdentities {
		if binding.TeamID == "" {
			continue
		}
		if grant, isGrant, err := runGrant(binding.IdentityHome); isGrant {
			if err != nil || grant.Service.Team != binding.TeamID {
				return refuse(codeWakeBindingUnverified, "receive_identities[%d]: the grant in %s is not for team %s: %v", index, binding.IdentityHome, binding.TeamID, err)
			}
			continue
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(binding.IdentityHome)
		if err != nil {
			return refuse(codeWakeBindingUnverified, "receive_identities[%d]: the team state of %s: %v", index, binding.IdentityHome, err)
		}
		membership := state.Membership(binding.TeamID)
		if membership == nil {
			return refuse(codeWakeBindingUnverified, "receive_identities[%d]: %s holds no membership of team %s", index, binding.IdentityHome, binding.TeamID)
		}
		certPath, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: binding.IdentityHome}, membership.CertPath)
		if err != nil {
			return refuse(codeWakeBindingUnverified, "receive_identities[%d]: the certificate path of team %s in %s: %v", index, binding.TeamID, binding.IdentityHome, err)
		}
		cert, err := awid.LoadTeamCertificate(certPath)
		if err != nil {
			return refuse(codeWakeBindingUnverified, "receive_identities[%d]: the certificate of %s for team %s: %v", index, binding.IdentityHome, binding.TeamID, err)
		}
		if strings.TrimSpace(cert.Team) != binding.TeamID {
			return refuse(codeWakeBindingUnverified, "receive_identities[%d]: the certificate of %s names team %s, not %s", index, binding.IdentityHome, cert.Team, binding.TeamID)
		}
	}
	return nil
}

// checkInstanceHome applies the released requirement, an absolute instance
// home, to the value as given, before any state is opened.
func checkInstanceHome(field, raw string) error {
	if raw == "" {
		return usage("%s is required", field)
	}
	if strings.TrimSpace(raw) != raw {
		return usage("%s %q has leading or trailing space", field, raw)
	}
	if !filepath.IsAbs(raw) {
		return usage("%s must be an absolute instance home path", field)
	}
	return nil
}

// jsonKeys are the exact field names a type decodes from.
func jsonKeys(v any) map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeOf(v)
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}

var (
	registrationKeys    = jsonKeys(wake.Registration{})
	receiveIdentityKeys = jsonKeys(wake.ReceiveIdentity{})
)

// checkExactKeys walks one JSON object and refuses a key the released
// decoder would match only case-insensitively, an unknown key or a duplicate,
// so the fields checked here are exactly the fields that are decoded.
func checkExactKeys(field string, data []byte, allowed map[string]bool) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return usage("%s must be a JSON object", field)
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return usage("invalid %s: %v", field, err)
		}
		key := tok.(string)
		if seen[key] {
			return usage("%s repeats the key %q", field, key)
		}
		seen[key] = true
		if !allowed[key] {
			return usage("%s has the unsupported key %q", field, key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return usage("invalid %s: %v", field, err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return usage("invalid %s: %v", field, err)
	}
	if dec.More() {
		return usage("%s holds more than one JSON value", field)
	}
	return nil
}

// wakeStore selects the standing store. Only register initializes one; the
// other commands report a missing store as nothing registered (nil store).
func wakeStore(stateDir string, initialize bool) (*wake.Store, error) {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	path, err := standingwake.Select(stateDir, userHome)
	if err != nil {
		return nil, storeRefusal(err)
	}
	if initialize {
		// A fresh store is published only once the socket it would use is
		// checked, so a refusal leaves the destination absent.
		if err := standingwake.Fence(path, wakeSocketPath(path)); err != nil {
			return nil, storeRefusal(err)
		}
		if err := standingwake.Initialize(path); err != nil {
			return nil, storeRefusal(err)
		}
	} else {
		exists, err := standingwake.Open(path)
		if err != nil {
			return nil, storeRefusal(err)
		}
		if !exists {
			return nil, nil
		}
	}
	// Fence every state path, including the control socket where the broker
	// will open it (it may be shortened outside the store), before the store
	// constructor creates anything.
	if err := standingwake.Fence(path, wakeSocketPath(path)); err != nil {
		return nil, storeRefusal(err)
	}
	return wake.NewStore(path)
}

func storeRefusal(err error) error {
	var r *standingwake.Refusal
	if errors.As(err, &r) {
		return refuse(r.Code, "%s", r.Error())
	}
	return usage("%v", err)
}

func readJSONSource(source string) ([]byte, error) {
	if strings.TrimSpace(source) == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(source)
}

// rawReceiveIdentity is what the standing checks read from a receive
// binding before the released decoding.
type rawReceiveIdentity struct {
	IdentityHome *string `json:"identity_home"`
}

// checkReceiveIdentity checks a binding's keys and resolves its identity
// home. Its team is confirmed after normalization (verifyBindingTeams).
func checkReceiveIdentity(field string, raw json.RawMessage) error {
	if err := checkExactKeys(field, raw, receiveIdentityKeys); err != nil {
		return err
	}
	var binding rawReceiveIdentity
	if err := json.Unmarshal(raw, &binding); err != nil {
		return usage("invalid %s: %v", field, err)
	}
	if binding.IdentityHome != nil {
		if err := resolveStandingIdentityHome(field+".identity_home", *binding.IdentityHome); err != nil {
			return err
		}
	}
	return nil
}

// checkRegistrationDocument applies the standing checks to the document's
// raw fields, before it is decoded the released way.
func checkRegistrationDocument(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return usage("invalid wake registration JSON: %v", err)
	}
	if _, present := fields["presence_identities"]; present {
		return refuse(codeRegistrationUnsupported, "presence_identities is not admitted by the standing client")
	}
	allowed := map[string]bool{}
	for key := range registrationKeys {
		if key != "presence_identities" {
			allowed[key] = true
		}
	}
	if err := checkExactKeys("the wake registration", data, allowed); err != nil {
		return err
	}
	var home string
	if err := json.Unmarshal(fields["home"], &home); err != nil {
		return usage("the wake registration needs a home string: %v", err)
	}
	if err := checkInstanceHome("home", home); err != nil {
		return err
	}
	for _, key := range []string{"identity_home", "primary_identity_home"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return usage("invalid %s: %v", key, err)
		}
		if err := resolveStandingIdentityHome(key, value); err != nil {
			return err
		}
	}
	if raw, ok := fields["receive_identities"]; ok && string(raw) != "null" {
		var bindings []json.RawMessage
		if err := json.Unmarshal(raw, &bindings); err != nil {
			return usage("invalid receive_identities: %v", err)
		}
		for i, binding := range bindings {
			if err := checkReceiveIdentity(fmt.Sprintf("receive_identities[%d]", i), binding); err != nil {
				return err
			}
		}
	}
	return nil
}

func newWakeCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "wake", Short: "Wake agents when mail arrives for them"}
	// Flag and argument errors are refusals too: exit 2 with the envelope.
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usage("%v", err) })
	noArgs := func(_ *cobra.Command, args []string) error {
		if len(args) > 0 {
			return usage("unexpected arguments: %v", args)
		}
		return nil
	}
	var stateDir string
	stateDirFlag := func(c *cobra.Command) {
		c.Flags().StringVar(&stateDir, "state-dir", "", "Broker state directory (default $"+standingwake.EnvVar+", else ~/.config/aweb-standing/wake)")
	}

	var (
		home, identityHome, delivery, runtimeDelivery, primaryIdentityHome, backend, registrationJSON, expectedBindingFile string
		receiveIdentityJSON                                                                                                []string
	)
	register := &cobra.Command{
		Use:   "register",
		Short: "Register an instance home with the standing wake broker",
		Args:  noArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if c.Flags().Changed("expected-binding-file") {
				return runGuardedWakeRegister(c, expectedBindingFile, registrationJSON, stateDir)
			}
			var reg wake.Registration
			if strings.TrimSpace(registrationJSON) != "" {
				data, err := readJSONSource(registrationJSON)
				if err != nil {
					return usage("read --registration-json: %v", err)
				}
				if err := checkRegistrationDocument(data); err != nil {
					return err
				}
				if err := json.Unmarshal(data, &reg); err != nil {
					return usage("invalid wake registration JSON: %v", err)
				}
			} else {
				if err := checkInstanceHome("--home", home); err != nil {
					return err
				}
				for field, value := range map[string]string{"--identity-home": identityHome, "--primary-identity-home": primaryIdentityHome} {
					if value == "" {
						continue
					}
					if err := resolveStandingIdentityHome(field, value); err != nil {
						return err
					}
				}
				reg = wake.Registration{
					Home:                strings.TrimSpace(home),
					IdentityHome:        strings.TrimSpace(identityHome),
					Delivery:            strings.TrimSpace(delivery),
					RuntimeDelivery:     strings.TrimSpace(runtimeDelivery),
					PrimaryIdentityHome: strings.TrimSpace(primaryIdentityHome),
					Backend:             strings.TrimSpace(backend),
				}
				for _, raw := range receiveIdentityJSON {
					if err := checkReceiveIdentity("--receive-identity-json", json.RawMessage(raw)); err != nil {
						return err
					}
					var binding wake.ReceiveIdentity
					if err := json.Unmarshal([]byte(raw), &binding); err != nil {
						return usage("invalid --receive-identity-json: %v", err)
					}
					reg.ReceiveIdentities = append(reg.ReceiveIdentities, binding)
				}
			}
			if err := verifyIdentityRecords(reg); err != nil {
				return err
			}
			if reg.RegisteredAt.IsZero() {
				reg.RegisteredAt = time.Now().UTC()
			}
			if err := reg.Validate(); err != nil {
				return usage("%s", err.Error())
			}
			// Normalize once: the bindings checked are the ones sent to the
			// broker and stored.
			normalized, err := reg.Normalized()
			if err != nil {
				return usage("%s", err.Error())
			}
			if err := verifyBindingTeams(normalized); err != nil {
				return err
			}
			reg = normalized
			store, err := wakeStore(stateDir, true)
			if err != nil {
				return err
			}
			_, err = wakeCallOrFallback(store, wake.ControlRequest{Op: wake.OpRegister, Registration: &reg}, func() error {
				return registerInStandingStore(store, reg)
			})
			return err
		},
	}
	register.Flags().StringVar(&home, "home", "", "Absolute instance home path")
	register.Flags().StringVar(&identityHome, "identity-home", "", "Absolute standing identity home the instance streams under")
	register.Flags().StringVar(&delivery, "delivery", "", "Delivery mode: session, native-channel or native-pi")
	register.Flags().StringVar(&runtimeDelivery, "runtime-delivery", "", "Explicit runtime delivery owner: external-session, native-channel or native-pi")
	register.Flags().StringVar(&primaryIdentityHome, "primary-identity-home", "", "Absolute native primary standing identity home")
	register.Flags().StringArrayVar(&receiveIdentityJSON, "receive-identity-json", nil, "JSON receive identity binding; repeat for multi-identity broker receive")
	register.Flags().StringVar(&registrationJSON, "registration-json", "", "Read the complete wake registration JSON from this file, or '-' for stdin")
	register.Flags().StringVar(&backend, "backend", "", "Terminal backend hint: tmux or herdr")
	register.Flags().StringVar(&expectedBindingFile, "expected-binding-file", "", "The seat binding's guarded wake effect: register the connected seat as --registration-json names it, once (needs --json)")
	stateDirFlag(register)

	var (
		deregisterHome, expectRegistration string
		requireManagedStop                 bool
	)
	deregister := &cobra.Command{
		Use:   "deregister",
		Short: "Remove an instance home from the standing wake broker",
		Long: "Remove an instance home from the standing wake broker.\n\n" +
			"With --require-managed-stop and --expect-registration FILE (the home's\n" +
			"managed_receiver from live wake status), the broker stops and joins the\n" +
			"captured managed worker and returns its receipt. That mode never falls\n" +
			"back to the ordinary deregister, and a lost answer is E_WAKE_STOP_UNKNOWN.\n" +
			"The receipt does not certify that accepted input completed.",
		Args: noArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			home := deregisterHome
			if err := checkInstanceHome("--home", home); err != nil {
				return err
			}
			if requireManagedStop != (expectRegistration != "") {
				return usage("--require-managed-stop and --expect-registration go together")
			}
			if requireManagedStop {
				receipt, err := guardedDeregister(stateDir, home, expectRegistration)
				if err != nil {
					return err
				}
				if jsonOutput, _ := c.Flags().GetBool("json"); jsonOutput {
					return json.NewEncoder(c.OutOrStdout()).Encode(receipt)
				}
				_, err = fmt.Fprintf(c.OutOrStdout(), "managed worker joined: home=%s generation=%d completed_at=%s; accepted input completion NOT certified\n",
					receipt.Receiver.Registration.Home, receipt.Receiver.Generation, receipt.CompletedAt.Format(time.RFC3339Nano))
				return err
			}
			store, err := wakeStore(stateDir, false)
			if err != nil || store == nil {
				// A missing store holds no registration: nothing to remove.
				return err
			}
			_, err = wakeCallOrFallback(store, wake.ControlRequest{Op: wake.OpDeregister, Home: home}, func() error {
				_, delErr := store.DeleteRegistration(home)
				return delErr
			})
			return err
		},
	}
	deregister.Flags().StringVar(&deregisterHome, "home", "", "Absolute instance home path")
	deregister.Flags().BoolVar(&requireManagedStop, "require-managed-stop", false, "Require the broker's receipt that the captured managed worker joined; never fall back")
	deregister.Flags().StringVar(&expectRegistration, "expect-registration", "", "The home's managed_receiver JSON from live wake status (file or '-')")
	stateDirFlag(deregister)

	var pauseHome string
	setPaused := func(paused bool) func(*cobra.Command, []string) error {
		return func(c *cobra.Command, _ []string) error {
			home := pauseHome
			if err := checkInstanceHome("--home", home); err != nil {
				return err
			}
			store, err := wakeStore(stateDir, false)
			if err != nil {
				return err
			}
			if store == nil {
				return refuse("error", "no standing wake store; %s is not registered", home)
			}
			op := wake.OpResume
			if paused {
				op = wake.OpPause
			}
			_, err = wakeCallOrFallback(store, wake.ControlRequest{Op: op, Home: home}, func() error {
				return wake.SetPausedInStore(store, home, paused)
			})
			return err
		}
	}
	pause := &cobra.Command{Use: "pause", Short: "Pause wakes for an instance home", Args: noArgs, RunE: setPaused(true)}
	resume := &cobra.Command{Use: "resume", Short: "Resume wakes for an instance home", Args: noArgs, RunE: setPaused(false)}
	for _, c := range []*cobra.Command{pause, resume} {
		c.Flags().StringVar(&pauseHome, "home", "", "Absolute instance home path")
		stateDirFlag(c)
	}

	var statusHome, minimumVersion string
	status := &cobra.Command{
		Use:   "status",
		Short: "Report the standing wake broker and each home's readiness",
		Args:  noArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			home := ""
			if statusHome != "" {
				if err := checkInstanceHome("--home", statusHome); err != nil {
					return err
				}
				canonical, err := wake.CanonicalHome(statusHome)
				if err != nil {
					return usage("invalid --home: %v", err)
				}
				home = canonical
			}
			current, verdicts, controlErr, err := wakeStatus(stateDir, home, minimumVersion, func() time.Time { return time.Now().UTC() })
			if err != nil {
				return err
			}
			if jsonOutput, _ := c.Flags().GetBool("json"); !jsonOutput {
				return writeWakeStatus(c.OutOrStdout(), current, verdicts)
			}
			controlError := ""
			if controlErr != nil {
				controlError = controlErr.Error()
			}
			var answer any = wakeStatusAnswer{Status: current, Readiness: verdicts, ControlError: controlError}
			if home != "" {
				answer = wakeHomeStatusAnswer{Status: current, Readiness: verdicts[0], ControlError: controlError}
			}
			return json.NewEncoder(c.OutOrStdout()).Encode(answer)
		},
	}
	status.Flags().StringVar(&statusHome, "home", "", "Report readiness for this absolute instance home")
	status.Flags().StringVar(&minimumVersion, "min-daemon-version", "", "Required daemon release version for the readiness verdict")
	stateDirFlag(status)

	runCmd := newWakeRunCommand(&stateDir, stateDirFlag, noArgs)

	for _, c := range []*cobra.Command{register, deregister, pause, resume, status, runCmd} {
		run := c.RunE
		c.RunE = func(c *cobra.Command, args []string) error {
			err := run(c, args)
			var typed *refusal
			if err == nil || errors.As(err, &typed) {
				return err
			}
			// Every failure of an exit-only command is one envelope too.
			return &refusal{code: "error", message: err.Error(), exit: 1}
		}
	}
	cmd.AddCommand(register, deregister, pause, resume, status, runCmd, newWakeServiceCommand())
	return cmd
}
