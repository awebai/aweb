package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/internal/standinghome"
	"github.com/awebai/aw/internal/standingwake"
	"github.com/awebai/aw/internal/wake"
)

// The standing edition's wake surface: aw's spellings, argument arrays and
// registration document, on the clean client's own store and standing
// identity homes (docs/vectors/standing-wake-delta-v1.json; B9 §2.7).

const (
	codeIdentityHomeNotStanding = "identity_home_not_standing"
	codeWakeBindingUnverified   = "wake_binding_unverified"
	// wakeRestartCommand starts this client's broker; it is named when a
	// wedged daemon has to be restarted.
	wakeRestartCommand = "aweb wake run"
)

// refusal is a typed failure. Exit-only commands print it as one error
// envelope on stdout, with or without --json.
type refusal struct {
	code    string
	message string
	exit    int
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

// resolveStandingIdentityHome runs the standing resolver on a field's
// unmodified value, before any normalization, and requires a standing home.
func resolveStandingIdentityHome(field, raw string) error {
	value := raw
	home, err := standinghome.Resolve("", &value)
	if err != nil {
		var notStanding *standinghome.NotStandingError
		if errors.As(err, &notStanding) {
			return refuse(codeIdentityHomeNotStanding, "%s: %v", field, err)
		}
		return usage("%s: %v", field, err)
	}
	if home.State != standinghome.StateStanding {
		return refuse(codeIdentityHomeNotStanding, "%s: %s is not a standing identity home", field, raw)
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
	IdentityHome *string         `json:"identity_home"`
	TeamID       json.RawMessage `json:"team_id"`
}

// checkReceiveIdentity resolves a binding's identity home and refuses a team
// claim: no standing record holds a verified membership yet, so a claimed
// team_id is not backed by the home's facts.
func checkReceiveIdentity(field string, raw json.RawMessage) error {
	var binding rawReceiveIdentity
	if err := json.Unmarshal(raw, &binding); err != nil {
		return usage("invalid %s: %v", field, err)
	}
	if binding.IdentityHome != nil {
		if err := resolveStandingIdentityHome(field+".identity_home", *binding.IdentityHome); err != nil {
			return err
		}
	}
	if len(binding.TeamID) > 0 && string(binding.TeamID) != "null" && string(binding.TeamID) != `""` {
		return refuse(codeWakeBindingUnverified, "%s claims team_id %s, which no verified membership of its identity home backs", field, binding.TeamID)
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
		return usage("presence_identities is not admitted by the standing client")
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
	cmd := &cobra.Command{Use: "wake", Short: "The standing wake broker"}
	var stateDir string
	stateDirFlag := func(c *cobra.Command) {
		c.Flags().StringVar(&stateDir, "state-dir", "", "Broker state directory (default $"+standingwake.EnvVar+", else ~/.config/aweb-standing/wake)")
	}

	var (
		home, identityHome, delivery, runtimeDelivery, primaryIdentityHome, backend, registrationJSON string
		receiveIdentityJSON                                                                           []string
	)
	register := &cobra.Command{
		Use:   "register",
		Short: "Register an instance home with the standing wake broker",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var reg wake.Registration
			if strings.TrimSpace(registrationJSON) != "" {
				data, err := readJSONSource(registrationJSON)
				if err != nil {
					return err
				}
				if err := checkRegistrationDocument(data); err != nil {
					return err
				}
				if err := json.Unmarshal(data, &reg); err != nil {
					return usage("invalid wake registration JSON: %v", err)
				}
			} else {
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
			if reg.RegisteredAt.IsZero() {
				reg.RegisteredAt = time.Now().UTC()
			}
			if err := reg.Validate(); err != nil {
				return usage("%s", err.Error())
			}
			store, err := wakeStore(stateDir, true)
			if err != nil {
				return err
			}
			_, err = wake.CallOrFallback(store, wake.ControlRequest{Op: wake.OpRegister, Registration: &reg}, wakeRestartCommand, func() error {
				return wake.RegisterInStore(store, reg)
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
	stateDirFlag(register)

	var deregisterHome string
	deregister := &cobra.Command{
		Use:   "deregister",
		Short: "Remove an instance home from the standing wake broker",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			home := strings.TrimSpace(deregisterHome)
			if home == "" {
				return usage("--home is required")
			}
			store, err := wakeStore(stateDir, false)
			if err != nil || store == nil {
				// A missing store holds no registration: nothing to remove.
				return err
			}
			_, err = wake.CallOrFallback(store, wake.ControlRequest{Op: wake.OpDeregister, Home: home}, wakeRestartCommand, func() error {
				_, delErr := store.DeleteRegistration(home)
				return delErr
			})
			return err
		},
	}
	deregister.Flags().StringVar(&deregisterHome, "home", "", "Absolute instance home path")
	stateDirFlag(deregister)

	var pauseHome string
	setPaused := func(paused bool) func(*cobra.Command, []string) error {
		return func(c *cobra.Command, _ []string) error {
			home := strings.TrimSpace(pauseHome)
			if home == "" {
				return usage("--home is required")
			}
			store, err := wakeStore(stateDir, false)
			if err != nil {
				return err
			}
			if store == nil {
				return &refusal{code: "error", message: fmt.Sprintf("no standing wake store; %s is not registered", home), exit: 1}
			}
			op := wake.OpResume
			if paused {
				op = wake.OpPause
			}
			_, err = wake.CallOrFallback(store, wake.ControlRequest{Op: op, Home: home}, wakeRestartCommand, func() error {
				return wake.SetPausedInStore(store, home, paused)
			})
			return err
		}
	}
	pause := &cobra.Command{Use: "pause", Short: "Pause wakes for an instance home", Args: cobra.NoArgs, RunE: setPaused(true)}
	resume := &cobra.Command{Use: "resume", Short: "Resume wakes for an instance home", Args: cobra.NoArgs, RunE: setPaused(false)}
	for _, c := range []*cobra.Command{pause, resume} {
		c.Flags().StringVar(&pauseHome, "home", "", "Absolute instance home path")
		stateDirFlag(c)
	}

	cmd.AddCommand(register, deregister, pause, resume)
	return cmd
}
