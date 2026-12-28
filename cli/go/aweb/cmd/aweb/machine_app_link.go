package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// A machine tells the servers of its person's app which agents it has and what
// each one does (docs/machine-link.md). It calls them, and takes nothing from
// their answers but a number.

const (
	appLinkPath   = "/machines/v1/agent-states"
	appLinkPrefix = "aweb.machine-link.agent-states/1\n"

	appLinkMostAgents = 1000
	appLinkMostBytes  = 262144
	appLinkCallLimit  = 15 * time.Second

	codeAppLinkClock = "clock_wrong"
)

// appLinkTimes are the waits of the link; a test shortens them.
type appLinkTimes struct {
	// apart is the least time between two calls to one server.
	apart time.Duration
	// retryFirst and retryMost bound the wait after a call that failed.
	retryFirst, retryMost time.Duration
	// withinLeast and withinMost bound the time that a server names.
	withinLeast, withinMost time.Duration
	// unknownAfter is how long the states count when the framework does not say them.
	unknownAfter time.Duration
}

var hostAppLinkTimes = appLinkTimes{
	apart:      2 * time.Second,
	retryFirst: 2 * time.Second, retryMost: 30 * time.Second,
	withinLeast: 5 * time.Second, withinMost: 5 * time.Minute,
	unknownAfter: 2 * time.Minute,
}

// linkName is the form of each name in a report: never a text.
var linkName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// appLink is one run of the service.
type appLink struct {
	// root is the machine's home, and name what its person calls it.
	root, name string
	resolver   awid.TXTResolver
	logf       func(string, ...any)
	times      appLinkTimes
	// watch gives the agents to say, at once and at each change, until it
	// fails or ctx ends.
	watch func(ctx context.Context, say func([]linkedAgent)) error

	mu sync.Mutex
	// agents are the machine's, as JSON, nil until the framework said them.
	agents json.RawMessage
	// changed is closed when agents is replaced.
	changed chan struct{}
}

func (l *appLink) run(ctx context.Context, apps []string) {
	l.changed = make(chan struct{})
	var all sync.WaitGroup
	all.Go(func() { l.look(ctx) })
	for _, app := range apps {
		all.Go(func() { l.tell(ctx, app) })
	}
	all.Wait()
}

// say has each server told that these are the machine's agents.
func (l *appLink) say(agents []linkedAgent) {
	data, err := json.Marshal(append([]linkedAgent{}, agents...))
	if err != nil {
		l.logf("app-link: %v", err)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if string(data) != string(l.agents) {
		l.agents = data
		close(l.changed)
		l.changed = make(chan struct{})
	}
}

func (l *appLink) now() (agents json.RawMessage, changed <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.agents, l.changed
}

// look watches the agents for as long as the service runs. When the framework
// has not answered for a while, the states are said as not known.
func (l *appLink) look(ctx context.Context) {
	var (
		last   []linkedAgent
		wait   time.Duration
		failed time.Time
	)
	for {
		began := time.Now()
		err := l.watch(ctx, func(agents []linkedAgent) {
			if !failed.IsZero() {
				l.logf("app-link: the agents of this machine are read again")
			}
			last, failed = agents, time.Time{}
			l.say(agents)
		})
		if ctx.Err() != nil {
			return
		}
		if failed.IsZero() {
			failed = time.Now()
			l.logf("app-link: the agents of this machine cannot be read: %v", err)
		}
		if time.Since(failed) >= l.times.unknownAfter && last != nil {
			for i := range last {
				last[i].State = nil
			}
			l.say(last)
		}
		if time.Since(began) > l.times.retryMost {
			wait = 0
		}
		wait = l.longer(wait)
		if !sleepUntil(ctx, wait) {
			return
		}
	}
}

// tell has one server know the agents until ctx ends.
func (l *appLink) tell(ctx context.Context, app string) {
	var (
		wait  time.Duration
		taken bool
		// why is the last failure that was said.
		why string
	)
	for {
		agents, changed := l.now()
		if agents == nil {
			select {
			case <-ctx.Done():
				return
			case <-changed:
				continue
			}
		}
		within, err := l.send(ctx, app, agents)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if taken || err.Error() != why {
				taken, why = false, err.Error()
				l.logf("app-link: %s has not taken the report, and is tried again: %s", app, why)
			}
			wait = l.longer(wait)
			// Not every machine at one moment, when the server is back.
			if !sleepUntil(ctx, l.times.retryFirst/2+rand.N(wait)) {
				return
			}
			continue
		}
		if !taken {
			taken = true
			l.logf("app-link: %s takes this machine's reports", app)
		}
		wait = 0
		if !sleepUntil(ctx, l.times.apart) {
			return
		}
		// A sign of life comes a little before the time that the server named.
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-time.After(within - rand.N(within/5) - l.times.apart):
		}
	}
}

func (l *appLink) longer(wait time.Duration) time.Duration {
	return min(max(2*wait, l.times.retryFirst), l.times.retryMost)
}

// send signs one report as the machine and gives it to the server at app. It
// returns in what time the server wants to hear the next one.
func (l *appLink) send(ctx context.Context, app string, agents json.RawMessage) (time.Duration, error) {
	home, err := standinghome.Resolve(l.root, &l.root)
	if err != nil {
		return 0, err
	}
	self, err := loadStandingIdentity(home, l.resolver)
	if err != nil {
		return 0, err
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return 0, err
	}
	body, err := signedAgentReport(self.key, linkedMachine{ID: self.id, DIDKey: self.record.DID, Domain: chain.Leaf().Domain(), Name: l.name}, version, app, time.Now(), agents)
	if err != nil {
		return 0, err
	}
	if len(body) > appLinkMostBytes {
		return 0, fmt.Errorf("its agents do not fit in one report (%d bytes)", len(body))
	}
	var answer struct {
		NextWithin float64 `json:"next_within"`
	}
	if err := postJSON(ctx, appLinkCallLimit, "app-link", app+appLinkPath, body, &answer, func(client *http.Client, req *http.Request) (*http.Response, error) {
		// Each call has a connection of its own: one kept over the machine's
		// sleep is dead when it wakes.
		req.Close = true
		return awid.DoNoRedirect(client, req)
	}); err != nil {
		return 0, appLinkFailure(err)
	}
	within := min(max(answer.NextWithin, l.times.withinLeast.Seconds()), l.times.withinMost.Seconds())
	return time.Duration(within * float64(time.Second)), nil
}

// linkedMachine is who reports. The server knows it by ID; Name is a label.
type linkedMachine struct {
	ID     string `json:"id"`
	DIDKey string `json:"did_key"`
	Domain string `json:"domain"`
	Name   string `json:"name"`
}

// signedAgentReport is the call's body: the report's exact text, and the
// machine's signature over it.
func signedAgentReport(key ed25519.PrivateKey, machine linkedMachine, client, app string, madeAt time.Time, agents json.RawMessage) ([]byte, error) {
	report, err := json.Marshal(struct {
		Machine    linkedMachine   `json:"machine"`
		Client     string          `json:"client"`
		ServiceURL string          `json:"service_url"`
		MadeAt     string          `json:"made_at"`
		Whole      bool            `json:"whole"`
		Agents     json.RawMessage `json:"agents"`
	}{machine, client, app, madeAt.UTC().Format("2006-01-02T15:04:05.000Z"), true, agents})
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Report    string `json:"report"`
		Signature string `json:"signature"`
	}{string(report), signaturewire.SignStd(key, append([]byte(appLinkPrefix), report...))})
}

// appLinkCodes are the codes that the contract names.
var appLinkCodes = []string{"too_large", "malformed", "signature_invalid", "wrong_service", codeAppLinkClock,
	"machine_not_yours", "cannot_check", "report_not_newer", "too_soon"}

// appLinkFailure says why a call failed and repeats nothing that came from the
// other end, since an agent can read the log: a code only when the contract
// names it, and not the transport's error, which can quote what a peer wrote
// (enrolmentRefused) and names a port that is new at each call.
func appLinkFailure(err error) error {
	var refused *awid.APIError
	var unreached *url.Error
	switch code := awid.RefusalCode(err); {
	case code == codeAppLinkClock:
		return errors.New("its clock and this machine's differ, as they can after a sleep (" + code + ")")
	case errors.As(err, &refused) && slices.Contains(appLinkCodes, code):
		return fmt.Errorf("HTTP %d %s", refused.StatusCode, code)
	case refused != nil:
		return fmt.Errorf("HTTP %d", refused.StatusCode)
	case errors.As(err, &unreached):
		return errors.New("it could not be reached, or what answered there is not a web service")
	}
	return errors.New("its answer is not the agreed one")
}

// appLinkExitNotSetUp is EX_CONFIG: started again as it is, the service ends
// the same way, so its unit does not start it again (docs/machine-link.md).
const appLinkExitNotSetUp = 78

func appLinkNotSetUp(code, format string, args ...any) error {
	refused := refuse(code, format, args...)
	refused.exit = appLinkExitNotSetUp
	return refused
}

// newMachineAppLinkCommand is `aweb machine app-link`: the service that a unit
// of the host runs in the organisation's directory.
func newMachineAppLinkCommand() *cobra.Command {
	var apps []string
	var name string
	cmd := &cobra.Command{
		Use:   "app-link --app URL",
		Short: "Tell your app's server which agents this machine has and what they do, until it is stopped",
		Long: "Tell your app's server which agents this machine has and what they do.\n\n" +
			"Run it in your organization's directory, on each machine. It calls the server\n" +
			"at each change, and says that this machine is there when nothing changes. It\n" +
			"stays in the foreground until it is stopped. It sends names and states, signed\n" +
			"with this machine's key, and takes no order from the server.\n\n" +
			"URL is an origin: https, or http to this machine itself (http://127.0.0.1:4292).",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return appLinkNotSetUp("error", "it takes no argument: %q", args[0])
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(apps) == 0 {
				return appLinkNotSetUp("error", "--app names your app's server, as --app https://machine.example.org:4445")
			}
			for _, app := range apps {
				if canonical, origin, err := awid.CanonicalTeamServerURL(app); err != nil || canonical != origin || canonical != app {
					return appLinkNotSetUp("error", "--app is an https origin with no path, or http to this machine itself: %q is not", app)
				}
			}
			if name == "" {
				name, _ = os.Hostname()
			}
			if !linkName.MatchString(name) {
				return appLinkNotSetUp("error", "--name is one word of letters, digits, dots, dashes and underscores: %q is not", name)
			}
			root, err := machineHomePath()
			if err != nil {
				return err
			}
			if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
				return appLinkNotSetUp("machine_not_added", "this machine is not added. Run:\n\n  aweb machine add")
			} else if err != nil {
				return err
			}
			here, err := os.Getwd()
			if err != nil {
				return err
			}
			dir, in := organizationDirectoryOf(here)
			if !in {
				return appLinkNotSetUp(codeActServiceDirectory, "%s is not in an organization's directory: run this where its %s is", here, orgDefinitionFile)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			logf := func(format string, args ...any) {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
			}
			link := &appLink{root: root, name: name, resolver: teamServiceResolver, logf: logf, times: hostAppLinkTimes,
				watch: func(ctx context.Context, say func([]linkedAgent)) error {
					framework, err := releaseFramework()
					if err != nil {
						return err
					}
					return watchLinkedAgents(ctx, framework, dir, say)
				}}
			logf("app-link: %s tells %v which agents of %s it has", name, apps, dir)
			link.run(ctx, apps)
			return nil
		},
	}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return appLinkNotSetUp("error", "%v", err) })
	cmd.Flags().StringArrayVar(&apps, "app", nil, "The origin of your app's server; give it again for one more server")
	cmd.Flags().StringVar(&name, "name", "", "What you call this machine (default: its host name)")
	return cmd
}
