package wake

import (
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Status is what `aw wake status` reports and what the daemon mirrors into
// status.json so the CLI can answer while the daemon is down.
//
// It holds counts, ids, states and timestamps. It never holds message content
// (§6), and it holds no presented marks (§4).
type Status struct {
	UpdatedAt     time.Time `json:"updated_at"`
	StateDir      string    `json:"state_dir"`
	DaemonRunning bool      `json:"daemon_running"`
	DaemonPID     int       `json:"daemon_pid,omitempty"`
	// DaemonVersion and DaemonCommit are reported by the running daemon about
	// its own build. Daemons that predate these fields omit them, so a reader
	// must treat absence as unknown and never substitute its own version.
	DaemonVersion string `json:"daemon_version,omitempty"`
	DaemonCommit  string `json:"daemon_commit,omitempty"`
	// DaemonVersionState is set by the status reader (ClassifyDaemonVersion):
	// reported, unknown or not_running.
	DaemonVersionState string           `json:"daemon_version_state,omitempty"`
	MaxStreams         int              `json:"max_streams"`
	Streams            []StreamStatus   `json:"streams"`
	Instances          []InstanceStatus `json:"instances"`
	// RegistrationFaults lists registry files the broker could not use. Each
	// is skipped; every other registration is still served.
	RegistrationFaults []RegistrationFault `json:"registration_faults,omitempty"`
	// KeyHolder is what this service's team key holder holds, or why it holds
	// none, and its last error: the one read-only answer to what a running
	// holder does. Absent until the holder has started.
	KeyHolder *KeyHolderStatus `json:"key_holder,omitempty"`
	// MachineActs is which service this service asks for the acts of the
	// machine's owner, or why it asks none. Absent until its loop has
	// started.
	MachineActs *MachineActsStatus `json:"machine_acts,omitempty"`
	// AgentStates is each service that is told what this computer's agents
	// do. Absent until one has been called.
	AgentStates []AgentStatesStatus `json:"agent_states,omitempty"`
}

// AgentStatesStatus is one service that this computer tells what its agents
// do (docs/agent-state.md).
type AgentStatesStatus struct {
	Service string `json:"service"`
	// LastError is why the last call failed; empty when it did not.
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
}

// MachineActsStatus is the state of the loop that takes the acts of this
// machine's owner, as it reports it.
type MachineActsStatus struct {
	// Service is the service it asks, and Directory the organisation's
	// directory it runs the acts in.
	Service   string `json:"service,omitempty"`
	Directory string `json:"directory,omitempty"`
	// OwnDefinition says the organisation's definition in Directory is one
	// the machine made itself, for its owner's starts.
	OwnDefinition bool `json:"own_definition,omitempty"`
	// None says why it asks no service, when it asks none.
	None string `json:"none,omitempty"`
	// LastError is the last failure it logged, and LastErrorAt when.
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
	// KeyError is why the machine's encryption key is not published at its
	// registry, when it is not: until it is, the machine takes no typed
	// line.
	KeyError string `json:"key_error,omitempty"`
}

// KeyHolderStatus is the key holder's state, as it reports it. It names teams
// and registries, never a key.
type KeyHolderStatus struct {
	// Teams are the teams whose keys it holds, each with the registry it
	// reads the team at.
	Teams []KeyHolderTeam `json:"teams"`
	// None says why it holds no team's key, when it holds none.
	None string `json:"none,omitempty"`
	// LastError is the last failure it logged, and LastErrorAt when.
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
}

// KeyHolderTeam is one team whose key a holder holds.
type KeyHolderTeam struct {
	TeamID   string `json:"team_id"`
	Registry string `json:"registry"`
}

// RegistrationFault is one registry file that does not parse or names no
// usable home.
type RegistrationFault struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// Daemon version states for Status.DaemonVersionState.
const (
	// DaemonVersionReported means the running daemon reported its own version.
	DaemonVersionReported = "reported"
	// DaemonVersionUnknown means a daemon is running but did not report a
	// version. Its compatibility is unproven; this is not proof that it is
	// older than the CLI.
	DaemonVersionUnknown = "unknown"
	// DaemonVersionNotRunning means no daemon is running.
	DaemonVersionNotRunning = "not_running"
)

// ClassifyDaemonVersion sets DaemonVersionState from what the daemon itself
// reported. It never fills DaemonVersion in.
func (s *Status) ClassifyDaemonVersion() {
	switch {
	case !s.DaemonRunning:
		s.DaemonVersionState = DaemonVersionNotRunning
	case s.DaemonVersion != "":
		s.DaemonVersionState = DaemonVersionReported
	default:
		s.DaemonVersionState = DaemonVersionUnknown
	}
}

// StreamStatus is one identity's event stream.
type StreamStatus struct {
	IdentityHome string `json:"identity_home"`
	TeamID       string `json:"team_id,omitempty"`
	// Phase is starting, streaming, retrying, refused, stopped or over-bound.
	Phase string `json:"phase"`
	// Cause is why a retrying or refused stream is not streaming: the HTTP
	// status, the terminal event's name or "silence". For a refused stream it
	// is the refusal that holds the quarantine. It is empty when the failure
	// has no such name; LastError describes it.
	Cause string `json:"cause,omitempty"`
	// NextAttemptAt is when a retrying or refused stream is tried next.
	NextAttemptAt time.Time `json:"next_attempt_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	// LastErrorDetail is LastError's stable description; LastError's wording
	// is not a contract.
	LastErrorDetail *awid.ErrorDetail `json:"last_error_detail,omitempty"`
	UnreadCount     int               `json:"unread_count,omitempty"`
	ConnectedAt     time.Time         `json:"connected_at,omitempty"`
	// Admitted is false for a registration past the configured stream bound,
	// and for an identity whose stream the server refuses. Such a
	// registration is reported here, never silently dropped (§4).
	Admitted bool `json:"admitted"`
}

// ReceiveIdentityStatus is one broker-owned receive binding for an instance.
type ReceiveIdentityStatus struct {
	IdentityHome   string   `json:"identity_home"`
	TeamID         string   `json:"team_id,omitempty"`
	Label          string   `json:"label,omitempty"`
	DeliveryOwner  string   `json:"delivery_owner,omitempty"`
	EventClasses   []string `json:"event_classes,omitempty"`
	Controls       bool     `json:"controls,omitempty"`
	StreamAdmitted bool     `json:"stream_admitted"`
	StreamPhase    string   `json:"stream_phase,omitempty"`
	// StreamCause and StreamNextAttemptAt are the stream's Cause and
	// NextAttemptAt.
	StreamCause         string    `json:"stream_cause,omitempty"`
	StreamNextAttemptAt time.Time `json:"stream_next_attempt_at,omitzero"`
	StreamError         string    `json:"stream_error,omitempty"`
	// StreamErrorDetail is StreamError's stable description; StreamError's
	// wording is not a contract.
	StreamErrorDetail *awid.ErrorDetail `json:"stream_error_detail,omitempty"`
	UnreadCount       int               `json:"unread_count,omitempty"`
	ConnectedAt       time.Time         `json:"connected_at,omitempty"`
}

// InstancePhase is a registration's lifecycle position.
const (
	// PhasePending means no confirmed live inspect yet. Every pending state
	// and every error is tolerated here, and nothing is submitted.
	PhasePending = "pending"
	// PhaseActive means at least one confirmed live inspect has happened.
	PhaseActive = "active"
	// PhaseInactive means `stopped` was seen after a confirmed live
	// observation. Removal stays with the retire hook.
	PhaseInactive = "inactive"
)

// InstanceStatus is one registered instance.
type InstanceStatus struct {
	// Present only for a live accepted snapshot with no pending update. Store
	// fallback must never invent this managed ownership expectation.
	ManagedReceiver     *ManagedReceiver        `json:"managed_receiver,omitempty"`
	RegistrationPending bool                    `json:"registration_pending,omitempty"`
	Home                string                  `json:"home"`
	IdentityHome        string                  `json:"identity_home"`
	RuntimeDelivery     string                  `json:"runtime_delivery,omitempty"`
	PrimaryIdentityHome string                  `json:"primary_identity_home,omitempty"`
	ReceiveIdentities   []ReceiveIdentityStatus `json:"receive_identities,omitempty"`
	PresenceIdentities  []PresenceIdentity      `json:"presence_identities,omitempty"`
	Backend             string                  `json:"backend,omitempty"`
	Delivery            string                  `json:"delivery"`
	RegisteredAt        time.Time               `json:"registered_at"`
	Phase               string                  `json:"phase"`
	Paused              bool                    `json:"paused"`
	Evicted             int                     `json:"evicted_events"`
	LastInspectAt       time.Time               `json:"last_inspect_at,omitempty"`
	LastState           string                  `json:"last_state,omitempty"`
	LastError           string                  `json:"last_error,omitempty"`
	UnreadCount         int                     `json:"unread_count,omitempty"`
	StreamAdmitted      bool                    `json:"stream_admitted"`
	ChannelCore         ChannelCoreStatus       `json:"channel_core,omitempty"`
	ConflictHome        string                  `json:"conflict_home,omitempty"`
}
