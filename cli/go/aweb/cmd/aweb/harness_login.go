package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// A machine's owner signs a harness in on it by having the machine run the
// harness's own sign-in command (docs/machine-act.md; aweb-aein.12). The
// machine carries the command's text and, where the command asks, one typed
// line. It reads nothing in that text, and opens no file of the harness: it
// knows that the command runs, that it ended with exit 0 or otherwise, and
// what the harness's own status command then exits with.

const (
	// harnessLoginLimit is how long a sign-in command may run before it is
	// stopped: the life Codex gives its device code.
	harnessLoginLimit = 15 * time.Minute
	// harnessLoginKept is how long an ended sign-in and its text are kept.
	harnessLoginKept = 5 * time.Minute
	// harnessOutputKept is how much of a command's text is kept: beyond it
	// the oldest bytes go.
	harnessOutputKept = awid.MachineActSealedMax
	// harnessCommandLimit bounds a harness's status or sign-out command.
	harnessCommandLimit = time.Minute
	// A command given a pseudo-terminal sees one of this size: wide, so that
	// a link it prints is not wrapped.
	harnessTerminalRows, harnessTerminalColumns = 50, 200
	// harnessStopGrace is how long a command asked to end is waited for.
	harnessStopGrace = 5 * time.Second
	// harnessStatusKept is how long a harness's status is answered again
	// without its status command being run again.
	harnessStatusKept = time.Second

	// harnessUnanswered is the code of a failure: a harness's status or
	// sign-out command could not be run, or did not end.
	harnessUnanswered = "harness_unanswered"
	// harnessNotInstalled is the code of a failure: the harness's command
	// is not on this machine, as the wake service finds commands.
	harnessNotInstalled = "harness_not_installed"
)

// harnessMethod is one way of signing a harness in: the exact command, and
// whether its standard input is a pipe its owner's typed line is written to.
// A command that takes no line has its standard input closed. A command
// that refuses to run without a terminal is given a pseudo-terminal, which
// nothing is written to: what it prints there is carried byte for byte, as
// any other command's text.
type harnessMethod struct {
	command  []string
	typed    bool
	terminal bool
}

// harnessCommands is a harness's own commands for signing in, by method,
// for saying whether it is signed in, by its exit, and for signing out.
type harnessCommands struct {
	methods map[string]harnessMethod
	status  []string
	logout  []string
}

// harnessSignIns is the closed list of the sign-ins a machine runs. An act
// names a harness and a method of it, and never a command. No entry runs
// `claude setup-token`, whose product is a token on a screen, or a command
// of pi's that prints a credential.
var harnessSignIns = map[string]harnessCommands{
	"codex": {
		methods: map[string]harnessMethod{"chatgpt-device": {command: []string{"codex", "login", "--device-auth"}}},
		status:  []string{"codex", "login", "status"},
		logout:  []string{"codex", "logout"},
	},
	"claude": {
		methods: map[string]harnessMethod{
			"claudeai": {command: []string{"claude", "auth", "login", "--claudeai"}, typed: true},
			"console":  {command: []string{"claude", "auth", "login", "--console"}, typed: true},
		},
		status: []string{"claude", "auth", "status"},
		logout: []string{"claude", "auth", "logout"},
	},
	// pi signs in to a ChatGPT account only, by device code, and only under
	// a terminal. It asks nothing and is typed nothing.
	"pi": {
		methods: map[string]harnessMethod{
			"chatgpt-device": {command: []string{"pi", "auth", "login", "openai-codex", "--no-browser"}, terminal: true},
		},
		status: []string{"pi", "auth", "check", "--provider", "openai-codex"},
		logout: []string{"pi", "auth", "logout", "openai-codex"},
	},
}

// harnessFailure is a harness act that failed, by its code: the machine
// tried, and its harness did not answer. Any other error of a harness act
// is a refusal, with nothing run.
type harnessFailure string

func (f harnessFailure) Error() string { return string(f) }

// harnessOutput is the text of one command: append-only, read by a byte
// offset, and held in memory only. It keeps the last harnessOutputKept
// bytes.
type harnessOutput struct {
	mu   sync.Mutex
	kept []byte
	end  int64
	// gone is set once the text was wiped: nothing is kept from then on.
	gone bool
}

func (o *harnessOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.gone {
		return len(p), nil
	}
	o.kept = append(o.kept, p...)
	if over := len(o.kept) - harnessOutputKept; over > 0 {
		o.kept = append([]byte{}, o.kept[over:]...)
	}
	o.end += int64(len(p))
	return len(p), nil
}

// read is the bytes after the offset after: the offset of the first byte
// returned, which is later than after when the oldest bytes went, the bytes,
// and the offset of the end.
func (o *harnessOutput) read(after int64) (int64, []byte, int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	from := max(min(max(after, 0), o.end), o.end-int64(len(o.kept)))
	return from, append([]byte{}, o.kept[int64(len(o.kept))-(o.end-from):]...), o.end
}

// wipe drops the text, for good: what the command prints from then on is
// not kept either.
func (o *harnessOutput) wipe() {
	o.mu.Lock()
	defer o.mu.Unlock()
	clear(o.kept)
	o.kept, o.gone = nil, true
}

// harnessLogin is one sign-in: a running command, or one that ended and is
// not yet forgotten.
type harnessLogin struct {
	id, owner, harness string
	// pid is the command this machine started, which is what it stops.
	pid    int
	output harnessOutput
	typed  io.WriteCloser
	// terminal is the pseudo-terminal of a command that was given one, and
	// printed is closed once all the command printed there has been read.
	terminal *os.File
	printed  chan struct{}
	// end asks the command to end, and running has ended once it was asked;
	// done is closed once the command has ended and the harness's status
	// was asked.
	running context.Context
	end     context.CancelFunc
	done    chan struct{}

	mu       sync.Mutex
	state    string
	signedIn *bool
	// exited is set once the command has ended, before what came of it is
	// known: from then on the sign-in takes no line and no cancel.
	// cancelled is set by a cancel taken before that.
	exited    bool
	cancelled bool

	// group guards collected, which is set as this machine goes on to
	// collect the command: no process group is signalled from then on.
	group     sync.Mutex
	collected bool
}

// signal signals what this machine started as command: its process group,
// while the command has not been collected and so the group's id is still
// its own. Once it has been, or where its end could not be seen first, no
// group is signalled: the command alone is, by its handle.
func (l *harnessLogin) signal(command *exec.Cmd, signal syscall.Signal) error {
	l.group.Lock()
	defer l.group.Unlock()
	if l.collected {
		return signalCommand(command, signal)
	}
	return signalGroup(command, signal)
}

// signalCommand signals the command alone, by its handle, which refuses
// once the command has been collected. Windows has no signal to ask with.
func signalCommand(command *exec.Cmd, signal syscall.Signal) error {
	if runtime.GOOS == "windows" {
		return command.Process.Kill()
	}
	return command.Process.Signal(signal)
}

// takes reports whether the sign-in's command still runs and so takes a
// line, or a cancel, which it then notes: a cancel is taken before the
// command has ended, or not at all.
func (l *harnessLogin) takes(cancel bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != awid.HarnessLoginRunning || l.exited {
		return false
	}
	l.cancelled = l.cancelled || cancel
	return true
}

// launch starts the sign-in's command: with a pseudo-terminal of
// harnessTerminalColumns columns that nothing is written to, when its way
// asks for one, and otherwise with its two outputs as one text and its
// standard input a pipe for the typed line, or closed.
func (l *harnessLogin) launch(command *exec.Cmd, way harnessMethod) error {
	if way.terminal {
		terminal, err := pty.StartWithSize(command, &pty.Winsize{Rows: harnessTerminalRows, Cols: harnessTerminalColumns})
		if err != nil {
			return err
		}
		l.terminal, l.printed = terminal, make(chan struct{})
		go func() {
			defer close(l.printed)
			_, _ = io.Copy(&l.output, terminal)
		}()
		return nil
	}
	command.Stdout, command.Stderr = &l.output, &l.output
	if way.typed {
		typed, err := command.StdinPipe()
		if err != nil {
			return err
		}
		l.typed = typed
	}
	return command.Start()
}

// ended closes what the sign-in's command was given, once the command has
// ended. All a command printed to a pseudo-terminal has been read by then,
// unless something it left behind still holds the terminal after the grace.
func (l *harnessLogin) ended(grace time.Duration) {
	if l.typed != nil {
		_ = l.typed.Close()
	}
	if l.terminal != nil {
		select {
		case <-l.printed:
		case <-time.After(grace):
		}
		_ = l.terminal.Close()
		<-l.printed
	}
}

// standing is the sign-in's state and, once its command has ended, whether
// the harness's own status command says it is signed in.
func (l *harnessLogin) standing() (string, *bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state, l.signedIn
}

// harnessLogins is the sign-ins of one machine: at most one for each
// harness, in memory only.
type harnessLogins struct {
	commands    map[string]harnessCommands
	home        string
	limit, kept time.Duration
	// grace is how long a command asked to end is waited for.
	grace time.Duration
	now   func() time.Time
	// logf writes to the wake service's log.
	logf func(string, ...any)
	// after runs f once d has passed.
	after func(d time.Duration, f func())

	// busy holds one lock for each harness, held while one of its commands
	// is started or its status or sign-out command runs: a harness's
	// command that does not answer holds no other harness.
	busy map[string]*sync.Mutex
	// mu guards current and status, and is never held while a command runs.
	mu      sync.Mutex
	current map[string]*harnessLogin
	status  map[string]harnessStatus
}

// harnessStatus is what a harness's status command last said, and when.
type harnessStatus struct {
	signedIn bool
	at       time.Time
}

// newHarnessLogins is the sign-ins of a machine that runs commands, in the
// directory home, which is also their HOME.
func newHarnessLogins(commands map[string]harnessCommands, home string, now func() time.Time, logf func(string, ...any)) *harnessLogins {
	busy := map[string]*sync.Mutex{}
	for harness := range commands {
		busy[harness] = &sync.Mutex{}
	}
	return &harnessLogins{
		commands: commands, home: home, limit: harnessLoginLimit, kept: harnessLoginKept, grace: harnessStopGrace, now: now, logf: logf,
		after: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		busy:  busy, current: map[string]*harnessLogin{}, status: map[string]harnessStatus{},
	}
}

// runs is harness's sign-in whose command still runs, if one does.
func (l *harnessLogins) runs(harness string) bool {
	l.mu.Lock()
	login := l.current[harness]
	l.mu.Unlock()
	if login == nil {
		return false
	}
	select {
	case <-login.done:
		return false
	default:
		return true
	}
}

// said forgets what harness's status command last said: something may have
// changed it.
func (l *harnessLogins) said(harness string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.status, harness)
}

// command is a harness's command as this machine runs it: as the service's
// own user, in that user's home, with HOME, USER and PATH and nothing else.
func (l *harnessLogins) command(ctx context.Context, argv []string) *exec.Cmd {
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Dir = l.home
	command.Env = []string{"HOME=" + l.home, "PATH=" + os.Getenv("PATH")}
	if current, err := user.Current(); err == nil {
		command.Env = append(command.Env, "USER="+current.Username)
	}
	// The command is asked to end by the PID that was started, and what it
	// leaves holding its output is not waited for beyond the grace.
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = l.grace
	return command
}

// harnessInstalled reports whether the command named name is one this
// machine's wake service would start: found as the service starts a
// command, on its PATH or at its path, and executable. Nothing is run. It
// is the one way this machine tells that a harness is not installed, for a
// sign-in and for what it says it can start.
func harnessInstalled(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// installed reports whether harness is one this machine signs in and its
// command is on the machine.
func (l *harnessLogins) installed(harness string) bool {
	commands, listed := l.commands[harness]
	return listed && harnessInstalled(commands.status[0])
}

// run runs a harness's status or sign-out command to its end, and returns
// what it printed and whether it exited 0.
func (l *harnessLogins) run(ctx context.Context, argv []string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, harnessCommandLimit)
	defer cancel()
	if !harnessInstalled(argv[0]) {
		return nil, false, harnessFailure(harnessNotInstalled)
	}
	var output harnessOutput
	command := l.command(ctx, argv)
	command.Stdout, command.Stderr = &output, &output
	err := command.Run()
	var exited *exec.ExitError
	switch {
	case (err != nil && !errors.As(err, &exited)) || ctx.Err() != nil:
		return nil, false, harnessFailure(harnessUnanswered)
	}
	_, text, _ := output.read(0)
	return text, err == nil, nil
}

// asked runs harness's status command, and keeps what it said. The caller
// holds the harness's lock.
func (l *harnessLogins) asked(ctx context.Context, harness string) (bool, error) {
	_, signedIn, err := l.run(ctx, l.commands[harness].status)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		delete(l.status, harness)
		return false, err
	}
	l.status[harness] = harnessStatus{signedIn: signedIn, at: l.now()}
	return signedIn, nil
}

// signedIn is the state of harness: a sign-in of it runs, or what its own
// status command says. Asked again within harnessStatusKept, it gives the
// last answer and does not run the command again.
func (l *harnessLogins) signedIn(ctx context.Context, harness string) (string, error) {
	if _, listed := l.commands[harness]; !listed {
		return "", strictjson.Refuse(awid.MachineActHarnessUnsupported, "harness")
	}
	if l.runs(harness) {
		return awid.HarnessSigningIn, nil
	}
	l.busy[harness].Lock()
	defer l.busy[harness].Unlock()
	if l.runs(harness) {
		return awid.HarnessSigningIn, nil
	}
	l.mu.Lock()
	last, kept := l.status[harness]
	l.mu.Unlock()
	signedIn := last.signedIn
	if since := l.now().Sub(last.at); !kept || since < 0 || since >= harnessStatusKept {
		var err error
		if signedIn, err = l.asked(ctx, harness); err != nil {
			return "", err
		}
	}
	if signedIn {
		return awid.HarnessSignedIn, nil
	}
	return awid.HarnessNotSignedIn, nil
}

// start starts owner's sign-in of harness by method. It refuses while a
// sign-in of that harness runs, and, unless replace, when the harness says
// it is signed in already: a harness may sign out before it signs in.
func (l *harnessLogins) start(ctx context.Context, owner, harness, method string, replace bool) (*harnessLogin, error) {
	commands, listed := l.commands[harness]
	if !listed {
		return nil, strictjson.Refuse(awid.MachineActHarnessUnsupported, "harness")
	}
	way, listed := commands.methods[method]
	if !listed {
		return nil, strictjson.Refuse(awid.MachineActMethodUnsupported, "method")
	}
	if l.runs(harness) {
		return nil, strictjson.Refuse(awid.MachineActLoginInProgress, "a sign-in of %s runs", harness)
	}
	l.busy[harness].Lock()
	defer l.busy[harness].Unlock()
	if l.runs(harness) {
		return nil, strictjson.Refuse(awid.MachineActLoginInProgress, "a sign-in of %s runs", harness)
	}
	if !replace {
		signedIn, err := l.asked(ctx, harness)
		if err != nil {
			return nil, err
		}
		if signedIn {
			return nil, strictjson.Refuse(awid.MachineActAlreadySignedIn, "%s is signed in", harness)
		}
	}
	if !harnessInstalled(way.command[0]) {
		return nil, harnessFailure(harnessNotInstalled)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	running, end := context.WithCancel(context.Background())
	login := &harnessLogin{
		id: base64.RawURLEncoding.EncodeToString(id), owner: owner, harness: harness,
		running: running, end: end, done: make(chan struct{}), state: awid.HarnessLoginRunning,
	}
	// An installed command may be a wrapper whose child is what signs in.
	// The sign-in's command leads a process group of its own, and is ended
	// as that group: what this machine started, and nothing else.
	command := l.command(running, way.command)
	ownProcessGroup(command, way.terminal)
	command.Cancel = func() error { return login.signal(command, syscall.SIGTERM) }
	if err := login.launch(command, way); err != nil {
		end()
		return nil, harnessFailure(machineActNotLaunched)
	}
	login.pid = command.Process.Pid
	// The sign-in may change what the harness's status says, and takes the
	// place of an ended one.
	l.mu.Lock()
	delete(l.status, harness)
	if last := l.current[harness]; last != nil {
		last.output.wipe()
	}
	l.current[harness] = login
	l.mu.Unlock()
	started := l.now()
	l.after(l.limit, func() { l.stopAtLimit(login) })
	go l.wait(login, command, started)
	return login, nil
}

// stopAtLimit stops a sign-in whose command still runs at its limit. From
// that moment the sign-in is stopped, has no text and takes no line,
// however long its command takes to end; its harness takes no other
// sign-in until the command has.
func (l *harnessLogins) stopAtLimit(login *harnessLogin) {
	login.mu.Lock()
	// The text is gone at the limit in every case. A command that has
	// already ended by itself keeps its own outcome.
	login.output.wipe()
	if login.state == awid.HarnessLoginRunning && !login.exited {
		login.state = awid.HarnessLoginStopped
	}
	login.mu.Unlock()
	login.end()
}

// wait waits for a sign-in's command to end, asks the harness's own status
// command what came of it, and has the sign-in forgotten harnessLoginKept
// later. The text of a sign-in stopped at its limit is gone at once, and
// that of any other at its limit if that is sooner: no text outlives the
// limit.
func (l *harnessLogins) wait(login *harnessLogin, command *exec.Cmd, started time.Time) {
	defer close(login.done)
	// The command's end is seen before the command is collected. While it
	// is uncollected its id, which is its group's, cannot be another
	// process's: whatever is left of the group is ended then, whether the
	// command ended by itself or because the machine asked, and no group is
	// signalled afterwards.
	seen := exitSeen(command.Process.Pid)
	login.group.Lock()
	if seen == nil {
		login.mu.Lock()
		login.exited = true
		login.mu.Unlock()
		_ = signalGroup(command, syscall.SIGKILL)
	} else {
		l.logf("harness sign-in: the end of %s's command cannot be seen before it is collected, so what it started is not ended with it: %v", login.harness, seen)
	}
	login.collected = true
	login.group.Unlock()
	err := command.Wait()
	login.mu.Lock()
	login.exited = true
	login.mu.Unlock()
	if seen == nil {
		// Seen to be gone, by asking and not by a signal, before the
		// sign-in is said to have ended. A killed process cannot refuse:
		// the limit only bounds how long its new parent takes to collect
		// it.
		gone := time.NewTicker(10 * time.Millisecond)
		for limit := time.After(l.grace); !startedGone(command); {
			select {
			case <-gone.C:
				continue
			case <-limit:
			}
			break
		}
		gone.Stop()
	}
	login.end()
	login.ended(l.grace)
	l.busy[login.harness].Lock()
	signedIn, asked := l.asked(context.Background(), login.harness)
	l.busy[login.harness].Unlock()
	login.mu.Lock()
	stopped := login.state == awid.HarnessLoginStopped
	switch {
	case stopped:
	case login.cancelled:
		login.state = awid.HarnessLoginCancelled
	case err == nil, errors.Is(err, exec.ErrWaitDelay) && command.ProcessState.Success():
		// The command's own exit says how it ended, also when something it
		// started held its output past the grace.
		login.state = awid.HarnessLoginEndedOK
	default:
		login.state = awid.HarnessLoginEndedFailed
	}
	if asked == nil {
		login.signedIn = &signedIn
	}
	login.mu.Unlock()
	if left := l.limit - l.now().Sub(started); !stopped && left < l.kept {
		l.after(max(left, 0), login.output.wipe)
	}
	l.after(l.kept, func() { l.forget(login) })
}

// forget drops a sign-in and its text.
func (l *harnessLogins) forget(login *harnessLogin) {
	l.mu.Lock()
	defer l.mu.Unlock()
	login.output.wipe()
	if l.current[login.harness] == login {
		delete(l.current, login.harness)
	}
}

// find is owner's sign-in id, while the machine remembers it.
func (l *harnessLogins) find(owner, id string) (*harnessLogin, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, login := range l.current {
		if login.id == id && login.owner == owner {
			return login, nil
		}
	}
	return nil, strictjson.Refuse(awid.MachineActLoginUnknown, "login_id")
}

// running is owner's sign-in id, whose command still runs, and which has
// noted the cancel if this is one.
func (l *harnessLogins) running(owner, id string, cancel bool) (*harnessLogin, error) {
	login, err := l.find(owner, id)
	if err != nil {
		return nil, err
	}
	if !login.takes(cancel) {
		return nil, strictjson.Refuse(awid.MachineActLoginEnded, "the sign-in has ended")
	}
	return login, nil
}

// input writes line and a newline to the standard input of the command of
// owner's sign-in id, and nowhere else, and wipes line.
func (l *harnessLogins) input(owner, id string, line []byte) (*harnessLogin, error) {
	defer clear(line)
	login, err := l.running(owner, id, false)
	if err != nil {
		return nil, err
	}
	if login.typed == nil {
		return nil, strictjson.Refuse(awid.MachineActMethodUnsupported, "this sign-in takes no typed line")
	}
	typed := append(bytes.Clone(line), '\n')
	defer clear(typed)
	if _, err := login.typed.Write(typed); err != nil {
		// The command ended, or closed its input, as the line arrived.
		return nil, strictjson.Refuse(awid.MachineActLoginEnded, "the sign-in command takes no more input")
	}
	return login, nil
}

// cancel ends the command of owner's sign-in id, by the PID that was
// started, and returns once it and what it started are gone. A sign-in
// whose command has already ended is not cancelled: it has ended.
func (l *harnessLogins) cancel(owner, id string) (*harnessLogin, error) {
	login, err := l.running(owner, id, true)
	if err != nil {
		return nil, err
	}
	login.end()
	<-login.done
	return login, nil
}

// logout runs harness's own sign-out command, and returns whether it exited
// 0 and what it printed.
func (l *harnessLogins) logout(ctx context.Context, harness string) (string, []byte, error) {
	commands, listed := l.commands[harness]
	if !listed {
		return "", nil, strictjson.Refuse(awid.MachineActHarnessUnsupported, "harness")
	}
	if l.runs(harness) {
		return "", nil, strictjson.Refuse(awid.MachineActLoginInProgress, "a sign-in of %s runs", harness)
	}
	l.busy[harness].Lock()
	defer l.busy[harness].Unlock()
	if l.runs(harness) {
		return "", nil, strictjson.Refuse(awid.MachineActLoginInProgress, "a sign-in of %s runs", harness)
	}
	text, ok, err := l.run(ctx, commands.logout)
	// The sign-out may change what the harness's status says.
	l.said(harness)
	if err != nil {
		return "", nil, err
	}
	if ok {
		return awid.HarnessLoginEndedOK, text, nil
	}
	return awid.HarnessLoginEndedFailed, text, nil
}

// stop ends every sign-in command this machine started and still runs, and
// waits for each to have ended: a service that stops leaves none behind.
func (l *harnessLogins) stop() {
	l.mu.Lock()
	var running []*harnessLogin
	for _, login := range l.current {
		running = append(running, login)
	}
	l.mu.Unlock()
	for _, login := range running {
		login.end()
		<-login.done
	}
}
