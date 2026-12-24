package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/spf13/cobra"
)

const (
	mailServeVersion = 1
	// mailServeMaxRequest bounds a request's line: it carries what the reader
	// remembers of the person's senders (maxReaderState) beside the rest.
	mailServeMaxRequest = 12 << 20
	// mailServeMaxRecent and mailServeMaxNewest are the most mails of a thread
	// that a stream's first catch-up and a one-thread read give.
	mailServeMaxRecent, mailServeMaxNewest = 50, 500
	mailServeNewest                        = 200
	// mailServeMaxReaders is the cap of a process that is told none.
	mailServeMaxReaders = 500
)

// mailServeRequestWait is how long a connection may take to give its request;
// mailServeWriteWait, how long it may take no line. Variables for the tests.
var (
	mailServeRequestWait = 10 * time.Second
	mailServeWriteWait   = 30 * time.Second
)

// The codes of a request that the reader refuses.
const (
	codeBadRequest  = "bad_request"
	codeBadSeat     = "bad_seat"
	codeReadersFull = "readers_full"
)

func newMailServeCmd() *cobra.Command {
	var socket string
	var maxReaders int
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Read mail for many people, each under their own grant, over a local socket",
		Long: "Read mail for many people, for the service that acts for them: one process on a\n" +
			"Unix socket that only this user can open. A connection is one request for one\n" +
			"person, under that person's grant.\n\n" +
			"In, one JSON line: {\"v\":1,\"op\":OP,\"seat\":{…}} and the fields of the op. seat is\n" +
			"the object that `aweb id grant seat --from` reads, whose subject is a person.\n" +
			"  sync    the lines of `aweb mail sync --json`, out and in, until the connection\n" +
			"          closes. since, keepalive; recent (0 to 50, with no since): of each\n" +
			"          thread only its newest mails in the first catch-up. A line in\n" +
			"          {\"op\":\"seat\",\"seat\":{…}} gives the person's next grant.\n" +
			"  show    one thread, as `aweb mail show --conversation-id --newest --json`:\n" +
			"          conversation_id, newest (1 to 500, 200 when absent), before.\n" +
			"  ack     marks the mail message_id read.\n" +
			"  status  the process: its version, how many sync connections it serves and\n" +
			"          the most that it takes (--max-readers). No seat.\n" +
			"connect_url says where to connect when that is not the seat's aweb_url, which\n" +
			"stays what is signed. state is a list of what earlier connections of that\n" +
			"person gave in a state line; {\"type\":\"state\",\"state\":…} comes when the reader\n" +
			"learned something, and is all that it remembers: it takes the place of the\n" +
			"values that this connection was given and gave before.\n\n" +
			"A request that fails is one {\"type\":\"error\",\"code\":CODE} line. The process\n" +
			"writes nothing to disk, and holds no key but the session keys that it is given.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(socket) == "" {
				return usage("--socket is required: the path of the socket to listen on")
			}
			if maxReaders < 1 {
				return usage("--max-readers must be 1 or more")
			}
			// Not the command's own context: that one keeps what one command
			// reads of its team for as long as it runs, and this one runs for
			// weeks and for many people.
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer stop()
			defer context.AfterFunc(commandContext(cmd), stop)()
			return serveMail(ctx, socket, maxReaders)
		},
	}
	cmd.Flags().StringVar(&socket, "socket", "", "The path of the Unix socket to listen on")
	cmd.Flags().IntVar(&maxReaders, "max-readers", mailServeMaxReaders, "The most sync connections at once; one more is answered readers_full, for another process to take")
	return cmd
}

// mailServer is one process of `aweb mail serve`.
type mailServer struct {
	// transport is shared by the clients of every person: each request is
	// signed on its own, and nothing of a person is kept on a connection.
	transport http.RoundTripper
	// readers are the sync connections open now, at most maxReaders.
	readers    atomic.Int64
	maxReaders int64
}

// reserve takes a place for one more sync connection, when there is one.
func (p *mailServer) reserve() bool {
	for {
		open := p.readers.Load()
		if open >= p.maxReaders {
			return false
		}
		if p.readers.CompareAndSwap(open, open+1) {
			return true
		}
	}
}

func serveMail(ctx context.Context, socket string, maxReaders int) error {
	if err := wake.PrepareSocket(socket); err != nil {
		return err
	}
	if conn, err := net.Dial("unix", socket); err == nil {
		conn.Close()
		return usage("another process listens on %s", socket)
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		listener.Close()
		return err
	}
	transport := awid.NewSSETransport()
	defer transport.CloseIdleConnections()
	return (&mailServer{transport: transport, maxReaders: int64(maxReaders)}).serve(ctx, listener)
}

// serve answers the connections of listener until ctx ends, and returns when
// each has ended.
func (p *mailServer) serve(ctx context.Context, listener net.Listener) error {
	var open sync.WaitGroup
	defer open.Wait()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				// Too many open files for now: the streams that end free some.
				if !sleepUntil(ctx, 100*time.Millisecond) {
					return nil
				}
				continue
			}
			return err
		}
		open.Go(func() {
			defer conn.Close()
			p.answer(ctx, conn)
		})
	}
}

// mailServeRequest is the line with which a connection says what it asks.
type mailServeRequest struct {
	Version    int               `json:"v"`
	Op         string            `json:"op"`
	Seat       json.RawMessage   `json:"seat"`
	State      []json.RawMessage `json:"state"`
	ConnectURL string            `json:"connect_url"`
	// sync
	Since     string `json:"since"`
	Recent    *int   `json:"recent"`
	Keepalive bool   `json:"keepalive"`
	// show
	ConversationID string `json:"conversation_id"`
	Newest         *int   `json:"newest"`
	Before         string `json:"before"`
	// ack
	MessageID string `json:"message_id"`
}

// syncStateLine is all that a reader remembers of the person's senders.
type syncStateLine struct {
	Type  string      `json:"type"`
	State readerState `json:"state"`
}

type mailServeStatus struct {
	Type       string `json:"type"`
	Version    string `json:"version"`
	Readers    int64  `json:"readers"`
	MaxReaders int64  `json:"max_readers"`
}

// answer serves one connection.
func (p *mailServer) answer(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The end of the process ends the read that waits on the connection.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	out := json.NewEncoder(&deadlineWriter{conn: conn})
	fail := func(err error) { _ = out.Encode(serveErrorLine(err)) }

	in := bufio.NewReaderSize(conn, 64*1024)
	_ = conn.SetReadDeadline(time.Now().Add(mailServeRequestWait))
	request, err := readServeRequest(in)
	if err != nil {
		fail(err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if request.Op == "status" {
		_ = out.Encode(mailServeStatus{Type: "status", Version: version, Readers: p.readers.Load(), MaxReaders: p.maxReaders})
		return
	}
	reader, err := newMailReader(request, p.transport)
	if err != nil {
		fail(err)
		return
	}
	switch request.Op {
	case "sync":
		if !p.reserve() {
			fail(refuse(codeReadersFull, "this process serves the %d sync connections that it takes; ask another", p.maxReaders))
			return
		}
		defer p.readers.Add(-1)
		s := newMailSync(ctx, cancel, &deadlineWriter{conn: conn}, reader.transport)
		s.reader, s.seat, s.recent = reader, reader.messaging, request.Recent
		s.team, s.operation = reader.seat.Service.Team, "aweb mail serve"
		if err := s.run(ctx, in, request.Since, request.Keepalive); err != nil && s.grantEnded == nil && s.otherPerson == nil {
			fail(err)
		}
	case "show":
		p.one(ctx, reader, out, func(m messaging) (any, error) {
			newest := mailServeNewest
			if request.Newest != nil {
				newest = *request.Newest
			}
			answer, _, err := threadAnswer(ctx, m, request.ConversationID, 0, newest, request.Before)
			return answer, err
		})
	case "ack":
		p.one(ctx, reader, out, func(m messaging) (any, error) { return m.AckMessage(ctx, request.MessageID) })
	}
}

// one answers a request of one act: its answer, after what the reader learned
// for it.
func (p *mailServer) one(ctx context.Context, reader *mailReader, out *json.Encoder, act func(messaging) (any, error)) {
	m, err := reader.messaging(ctx)
	var answer any
	if err == nil {
		defer m.Close()
		m.SetHTTPClient(&http.Client{Timeout: awid.APITimeout(), Transport: reader.transport})
		answer, err = act(m)
	}
	if state, news, stateErr := reader.state(); stateErr == nil && news {
		_ = out.Encode(syncStateLine{Type: "state", State: state})
	}
	if err != nil {
		_ = out.Encode(serveErrorLine(err))
		return
	}
	_ = out.Encode(answer)
}

// serveErrorLine is the line of a request that failed, with the client's code
// for it and the HTTP status of a refusal.
func serveErrorLine(err error) syncErrorLine {
	var refused *refusal
	if errors.As(err, &refused) {
		return syncErrorLine{Type: "error", Code: refused.code, Message: syncErrorText(err)}
	}
	described := errorEnvelope(err, syncErrorText(err)).Error
	return syncErrorLine{Type: "error", Code: described.Code, Reason: described.Reason, Status: described.HTTPStatus, Message: described.Message}
}

// readServeRequest reads and checks the request's line.
func readServeRequest(in *bufio.Reader) (mailServeRequest, error) {
	var request mailServeRequest
	bad := func(format string, args ...any) (mailServeRequest, error) {
		return request, refuse(codeBadRequest, format, args...)
	}
	line, err := readBoundedLine(in, mailServeMaxRequest)
	if err != nil {
		return bad("a request is one line of at most %d bytes, given within %s", mailServeMaxRequest, mailServeRequestWait)
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || !uniqueExportMembers(line) {
		return bad("a request is one JSON object with the fields of `aweb mail serve`, each at most one time")
	}
	if request.Version != mailServeVersion {
		return bad("v must be %d", mailServeVersion)
	}
	// Each op's own fields; the others stay absent.
	allowed := mailServeRequest{Version: request.Version, Op: request.Op}
	if request.Op != "status" {
		allowed.Seat, allowed.State, allowed.ConnectURL = request.Seat, request.State, request.ConnectURL
		if len(request.Seat) == 0 {
			return bad("%s needs the grant to read under", awid.SanitizeErrorText(request.Op))
		}
	}
	switch request.Op {
	case "status":
	case "sync":
		allowed.Since, allowed.Recent, allowed.Keepalive = request.Since, request.Recent, request.Keepalive
		if request.Recent != nil && (*request.Recent < 0 || *request.Recent > mailServeMaxRecent || request.Since != "") {
			return bad("recent is 0 to %d, and only with no since", mailServeMaxRecent)
		}
	case "show":
		allowed.ConversationID, allowed.Newest, allowed.Before = request.ConversationID, request.Newest, request.Before
		if !conversationUUID.MatchString(request.ConversationID) {
			return bad("conversation_id is a lowercase UUID, as aweb prints one")
		}
		if request.Newest != nil && (*request.Newest < 1 || *request.Newest > mailServeMaxNewest) {
			return bad("newest is 1 to %d", mailServeMaxNewest)
		}
	case "ack":
		allowed.MessageID = request.MessageID
		if !conversationUUID.MatchString(request.MessageID) {
			return bad("message_id is a lowercase UUID, as aweb prints one")
		}
	default:
		return bad("op is sync, show, ack or status")
	}
	given, _ := json.Marshal(request)
	taken, _ := json.Marshal(allowed)
	if !bytes.Equal(given, taken) {
		return bad("the op %s does not take one of the fields given", request.Op)
	}
	return request, nil
}

// readBoundedLine reads one line, without its end, of at most limit bytes.
func readBoundedLine(in *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := in.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return nil, errors.New("line too long")
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return bytes.TrimRight(line, "\r\n"), err
	}
}

// deadlineWriter gives each write of a connection mailServeWriteWait: one that
// takes no line for that long is closed by its caller, which frees what the
// reader held for it.
type deadlineWriter struct{ conn net.Conn }

func (w *deadlineWriter) Write(p []byte) (int, error) {
	if err := w.conn.SetWriteDeadline(time.Now().Add(mailServeWriteWait)); err != nil {
		return 0, err
	}
	return w.conn.Write(p)
}

// connectTo sends the requests for base's origin to another address, connect.
// What is signed names base, and so does the Host header.
type connectTo struct {
	base, connect *url.URL
	next          http.RoundTripper
}

func (t *connectTo) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != t.base.Scheme || r.URL.Host != t.base.Host {
		return t.next.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	if r.Host == "" {
		r.Host = r.URL.Host
	}
	r.URL.Scheme, r.URL.Host = t.connect.Scheme, t.connect.Host
	return t.next.RoundTrip(r)
}

// mailReader is one connection's reader: the person's grant seat, and what it
// remembers of their senders, both in memory. Its methods answer for a sync
// that no connection asked for, which has none.
type mailReader struct {
	transport http.RoundTripper
	trust     *memoryTrust
	isLive    atomic.Bool

	mu   sync.Mutex
	seat standinghome.GrantSeat
}

func newMailReader(request mailServeRequest, transport http.RoundTripper) (*mailReader, error) {
	seat, err := readServeSeat(request.Seat)
	if err != nil {
		return nil, err
	}
	trust, err := newMemoryTrust(request.State)
	if err != nil {
		return nil, err
	}
	if request.ConnectURL != "" {
		connect, connectErr := url.Parse(request.ConnectURL)
		origin, originErr := awid.CanonicalServerOrigin(request.ConnectURL)
		base, baseErr := url.Parse(seat.Service.Base)
		if err := errors.Join(connectErr, originErr, baseErr); err != nil || origin != request.ConnectURL {
			return nil, refuse(codeBadRequest, "connect_url is a server's origin, exactly as its canonical form")
		}
		transport = &connectTo{base: base, connect: connect, next: transport}
	}
	return &mailReader{transport: transport, trust: trust, seat: seat}, nil
}

// readServeSeat is the seat of a request: a person's.
func readServeSeat(raw json.RawMessage) (standinghome.GrantSeat, error) {
	file, err := parseGrantSeatFile(raw, "seat")
	var seat standinghome.GrantSeat
	if err == nil {
		seat, err = file.seat()
	}
	if err != nil {
		return seat, refuse(codeBadSeat, "%s", err)
	}
	if !seatOfPerson(seat) {
		return seat, refuse(codeBadSeat, "the grant is not a person's")
	}
	return seat, nil
}

// messaging is the client of one act, under the grant that the reader has now.
func (r *mailReader) messaging(ctx context.Context) (messaging, error) {
	r.mu.Lock()
	seat := r.seat
	r.mu.Unlock()
	c, err := seatClientOf(ctx, seat, r.trust)
	if err != nil {
		return messaging{}, err
	}
	m := seatMessaging(c, seat, standinghome.Home{})
	m.renewable = true
	return m, nil
}

// takes says whether a line in is the reader's: the person's next grant.
func (r *mailReader) takes(line []byte) bool {
	if r == nil {
		return false
	}
	var op struct {
		Op string `json:"op"`
	}
	return json.Unmarshal(line, &op) == nil && op.Op == "seat"
}

// renew takes the person's next grant: for the same person, in the same team,
// at the same service and registries.
func (r *mailReader) renew(line []byte) error {
	var op struct {
		Op   string          `json:"op"`
		Seat json.RawMessage `json:"seat"`
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&op); err != nil || !uniqueExportMembers(line) {
		return refuse(codeBadSeat, "a renewal has the new grant and no other field")
	}
	next, err := readServeSeat(op.Seat)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if next.Service != r.seat.Service || next.Grant.Subject != r.seat.Grant.Subject {
		return refuse(codeBadSeat, "the new grant is of another person, team or service than the one this connection reads for")
	}
	r.seat = next
	return nil
}

// holds says whether grantID is the grant that the reader has now. A sync that
// no connection asked for has one grant, and never another.
func (r *mailReader) holds(grantID string) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seat.Grant.GrantID == grantID
}

// live says that the first catch-up has its synced line.
func (r *mailReader) live() bool { return r != nil && r.isLive.Load() }

func (r *mailReader) goLive() {
	if r != nil {
		r.isLive.Store(true)
	}
}

// state is all that the reader remembers, and whether that is news since the
// last time it was asked.
func (r *mailReader) state() (readerState, bool, error) {
	if r == nil {
		return readerState{}, false, nil
	}
	return r.trust.news()
}

// readerState is what a reader remembers between connections: the person's
// trust pins and the registry heads it has seen, as the pin store's document.
type readerState struct {
	Version int    `json:"v"`
	Pins    string `json:"pins"`
}

// memoryTrust is the trust store of one connection.
type memoryTrust struct {
	mu      sync.Mutex
	current *awid.PinStore
	told    *awid.PinStore
}

func newMemoryTrust(states []json.RawMessage) (*memoryTrust, error) {
	stores := make([]*awid.PinStore, 0, len(states))
	for _, raw := range states {
		var state readerState
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&state); err != nil || state.Version != 1 {
			return nil, refuse(codeBadRequest, "state is a list of the values that state lines gave")
		}
		store, err := awid.ParsePinStore([]byte(state.Pins))
		if err != nil {
			return nil, refuse(codeBadRequest, "a state value does not read: %s", err)
		}
		stores = append(stores, store)
	}
	current, err := awid.JoinPinStores(stores...)
	if err != nil {
		return nil, fmt.Errorf("the state values do not agree: %w", err)
	}
	trust := &memoryTrust{current: current}
	if len(stores) == 1 {
		// Several values are news even when nothing is learned: one takes
		// their place.
		trust.told = current
	} else if len(stores) == 0 {
		trust.told = awid.NewPinStore()
	}
	return trust, nil
}

func (t *memoryTrust) load() (*awid.PinStore, string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, err := t.current.Encode()
	if err != nil {
		return nil, "", err
	}
	pins, err := awid.ParsePinStore(data)
	return pins, "the reader's memory", err
}

func (t *memoryTrust) persist(_ string, expectedYAML, desiredYAML []byte) error {
	change, err := parsePinStoreChange(expectedYAML, desiredYAML)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	next, err := change.on(t.current)
	if err != nil {
		return err
	}
	t.current = next
	return nil
}

func (t *memoryTrust) news() (readerState, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.told != nil && t.told.SameTrust(t.current) {
		return readerState{}, false, nil
	}
	data, err := t.current.Encode()
	if err != nil {
		return readerState{}, false, err
	}
	t.told = t.current
	return readerState{Version: 1, Pins: string(data)}, true, nil
}
